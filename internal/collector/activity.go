package collector

import (
	"context"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/gravitational/teleport/api/defaults"
	"github.com/gravitational/teleport/api/types"
	"github.com/gravitational/teleport/api/types/events"
	"github.com/gravitational/trace"
	"golang.org/x/term"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	"github.com/lvnnew/telehound/internal/snapshot"
)

// Non-kube usage event types (newest-first scan).
var coreActivityEventTypes = []string{
	"user.login",
	"session.start",
	"exec",
	"scp",
	"sftp",
	"db.session.start",
	"app.session.start",
	"windows.desktop.session.start",
}

var kubeActivityEventTypes = []string{"kube.request"}

// ActivityOptions controls audit-log aggregation during scan.
type ActivityOptions struct {
	Window        time.Duration
	WindowStr     string
	MaxEvents     int           // overall / core event budget
	MaxKubeEvents int           // separate kube.request budget (0 = MaxEvents/2)
	TimeBudget    time.Duration // 0 = 2m; on exceed mark partial, do not fail
	Progress      io.Writer     // nil = auto (stderr if TTY)
	Now           time.Time
}

const defaultMaxEvents = 500_000
const pageSize = 1000
const defaultTimeBudget = 2 * time.Minute

// CollectActivity streams SearchEvents (newest-first) and stores aggregates on snap.Activity.
// Missing event permission fails with an actionable error (opt-in was requested).
func (c *Collector) CollectActivity(ctx context.Context, snap *snapshot.Snapshot, opt ActivityOptions) error {
	if c.Client == nil {
		return fmt.Errorf("collector: client is nil")
	}
	if snap == nil {
		return fmt.Errorf("collector: snapshot is nil")
	}
	if opt.Window <= 0 {
		return fmt.Errorf("activity window must be positive")
	}
	if opt.MaxEvents <= 0 {
		opt.MaxEvents = defaultMaxEvents
	}
	if opt.MaxKubeEvents <= 0 {
		opt.MaxKubeEvents = opt.MaxEvents / 2
		if opt.MaxKubeEvents < 1 {
			opt.MaxKubeEvents = 1
		}
	}
	if opt.TimeBudget <= 0 {
		opt.TimeBudget = defaultTimeBudget
	}
	now := opt.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	to := now
	from := to.Add(-opt.Window)
	windowStr := opt.WindowStr
	if windowStr == "" {
		windowStr = fmt.Sprintf("%dd", snapshot.WindowDaysApprox(opt.Window))
	}

	progress := opt.Progress
	if progress == nil && term.IsTerminal(int(os.Stderr.Fd())) {
		progress = os.Stderr
	}

	deadline := time.Now().Add(opt.TimeBudget)
	logStart, logErr := c.probeLogStart(ctx, to)
	if logErr != nil && isPermissionDenied(logErr) {
		return mapActivityError(logErr)
	}

	agg := newActivityAggregator()
	var (
		eventsScanned int
		partial       bool
		partialReason string
		oldestUsed    time.Time
	)

	scanStream := func(types []string, budget int, label string) {
		if budget <= 0 || partial {
			return
		}
		scanned, old, hitCap, timedOut, err := c.scanEventStream(ctx, from, to, types, budget, deadline, agg, progress, label)
		eventsScanned += scanned
		if !old.IsZero() && (oldestUsed.IsZero() || old.Before(oldestUsed)) {
			oldestUsed = old
		}
		if err != nil {
			if isPermissionDenied(err) {
				partial = true
				partialReason = "event search permission error mid-scan"
				return
			}
			// Timeouts → partial, not hard fail.
			partial = true
			partialReason = "time budget exceeded"
			return
		}
		if hitCap {
			partial = true
			if partialReason == "" {
				partialReason = fmt.Sprintf("hit %s event cap", label)
			}
		}
		if timedOut {
			partial = true
			partialReason = "time budget exceeded"
		}
	}

	scanStream(coreActivityEventTypes, opt.MaxEvents, "core")
	scanStream(kubeActivityEventTypes, opt.MaxKubeEvents, "kube.request")

	act := agg.build(windowStr, snapshot.WindowDaysApprox(opt.Window), from, to, oldestUsed, logStart, eventsScanned, opt.MaxEvents, partial, partialReason)
	snap.Activity = act
	if progress != nil {
		note := fmt.Sprintf("activity: %s window, %d events", windowStr, eventsScanned)
		if partial {
			note += " (partial"
			if partialReason != "" {
				note += " — " + partialReason
			}
			note += ")"
		}
		if act.CoverageNote != "" {
			note += "; " + act.CoverageNote
		}
		_, _ = fmt.Fprintln(progress, note)
	}
	return nil
}

// probeLogStart finds the oldest audit event of any type (limit 1, ascending)
// from well before the window to establish true log availability.
func (c *Collector) probeLogStart(ctx context.Context, to time.Time) (time.Time, error) {
	probeFrom := to.Add(-10 * 365 * 24 * time.Hour) // ~10y lookback
	batch, _, err := c.Client.SearchEvents(
		ctx, probeFrom, to, defaults.Namespace, nil, 1, types.EventOrderAscending, "",
	)
	if err != nil {
		return time.Time{}, err
	}
	if len(batch) == 0 {
		return time.Time{}, nil
	}
	return batch[0].GetTime().UTC(), nil
}

func (c *Collector) scanEventStream(
	ctx context.Context,
	from, to time.Time,
	eventTypes []string,
	budget int,
	deadline time.Time,
	agg *activityAggregator,
	progress io.Writer,
	label string,
) (scanned int, oldest time.Time, hitCap, timedOut bool, err error) {
	startKey := ""
	for {
		if err := ctx.Err(); err != nil {
			return scanned, oldest, hitCap, timedOut, err
		}
		if time.Now().After(deadline) {
			timedOut = true
			return scanned, oldest, hitCap, timedOut, nil
		}
		remaining := budget - scanned
		if remaining <= 0 {
			hitCap = true
			return scanned, oldest, hitCap, timedOut, nil
		}
		limit := pageSize
		if limit > remaining {
			limit = remaining
		}

		batch, next, searchErr := c.Client.SearchEvents(
			ctx, from, to, defaults.Namespace, eventTypes, limit,
			types.EventOrderDescending, startKey,
		)
		if searchErr != nil {
			if st, ok := status.FromError(trace.Unwrap(searchErr)); ok && st.Code() == codes.DeadlineExceeded {
				timedOut = true
				return scanned, oldest, hitCap, timedOut, nil
			}
			return scanned, oldest, hitCap, timedOut, searchErr
		}

		for _, ev := range batch {
			if !eventSuccessful(ev) {
				continue
			}
			t := ev.GetTime().UTC()
			if t.IsZero() {
				continue
			}
			if oldest.IsZero() || t.Before(oldest) {
				oldest = t
			}
			agg.ingest(ev)
			scanned++
			if scanned >= budget {
				hitCap = true
				break
			}
		}
		if progress != nil && scanned > 0 && scanned%5000 < pageSize {
			_, _ = fmt.Fprintf(progress, "activity[%s]: scanned %d…\n", label, scanned)
		}
		if hitCap {
			return scanned, oldest, hitCap, timedOut, nil
		}
		// Continue while next key is non-empty; short/empty pages still paginate
		// (DynamoDB/Athena/Firestore). Stop only on empty next or repeated key.
		if next == "" {
			return scanned, oldest, hitCap, timedOut, nil
		}
		if next == startKey {
			return scanned, oldest, hitCap, timedOut, nil
		}
		startKey = next
	}
}

func mapActivityError(err error) error {
	if err == nil {
		return nil
	}
	if isPermissionDenied(err) {
		return fmt.Errorf("missing permission to search audit events (resource \"event\", verbs list/read); add them to telehound-reader — see deploy/telehound-reader.yaml and docs/dormant.md: %s", trace.UserMessage(err))
	}
	if st, ok := status.FromError(trace.Unwrap(err)); ok && st.Code() == codes.DeadlineExceeded {
		return fmt.Errorf("activity search timed out: %w", err)
	}
	return fmt.Errorf("search audit events: %w", err)
}

func eventSuccessful(ev events.AuditEvent) bool {
	// Prefer typed Status.Success when present.
	switch e := ev.(type) {
	case *events.UserLogin:
		return e.Success
	case *events.DatabaseSessionStart:
		return e.Success
	case *events.WindowsDesktopSessionStart:
		return e.Success
	case *events.KubeRequest:
		return e.ResponseCode >= 200 && e.ResponseCode < 400
	case *events.Exec:
		if e.ExitCode != "" && e.ExitCode != "0" {
			return false
		}
		return !codeFailed(e.GetCode())
	case *events.SFTP:
		if e.Error != "" {
			return false
		}
		return !codeFailed(e.GetCode())
	case *events.SCP:
		return !codeFailed(e.GetCode())
	case *events.SessionStart, *events.AppSessionStart:
		return !codeFailed(ev.GetCode())
	default:
		return !codeFailed(ev.GetCode())
	}
}

// Teleport event codes: …I info/success, …E error, …F failure, …W warning.
func codeFailed(code string) bool {
	if code == "" {
		return false
	}
	return strings.HasSuffix(code, "E") || strings.HasSuffix(code, "F")
}

type activityAggregator struct {
	users map[string]*userAgg
	res   map[string]*resAgg // user|kind|name
}

type userAgg struct {
	lastLogin *time.Time
	lastSeen  *time.Time
	count     int
}

type resAgg struct {
	user, kind, name, host string
	last                   time.Time
	count                  int
	logins                 map[string]struct{}
}

func newActivityAggregator() *activityAggregator {
	return &activityAggregator{
		users: map[string]*userAgg{},
		res:   map[string]*resAgg{},
	}
}

func (a *activityAggregator) ingest(ev events.AuditEvent) {
	user, login, kind, name, host := extractActivity(ev)
	if user == "" {
		return
	}
	t := ev.GetTime().UTC()
	ua := a.users[user]
	if ua == nil {
		ua = &userAgg{}
		a.users[user] = ua
	}
	ua.count++
	if ua.lastSeen == nil || t.After(*ua.lastSeen) {
		tt := t
		ua.lastSeen = &tt
	}
	if ev.GetType() == "user.login" {
		if ua.lastLogin == nil || t.After(*ua.lastLogin) {
			tt := t
			ua.lastLogin = &tt
		}
	}
	if kind == "" || name == "" {
		return
	}
	key := user + "|" + kind + "|" + name
	ra := a.res[key]
	if ra == nil {
		ra = &resAgg{
			user:   user,
			kind:   kind,
			name:   name,
			host:   host,
			logins: map[string]struct{}{},
		}
		a.res[key] = ra
	}
	if host != "" && ra.host == "" {
		ra.host = host
	}
	ra.count++
	if t.After(ra.last) {
		ra.last = t
	}
	if login != "" {
		ra.logins[login] = struct{}{}
	}
}

func extractActivity(ev events.AuditEvent) (user, login, kind, name, host string) {
	switch e := ev.(type) {
	case *events.UserLogin:
		return principalFromUser(e.UserMetadata), e.Login, "", "", ""
	case *events.SessionStart:
		user = principalFromUser(e.UserMetadata)
		login = e.Login
		if e.KubernetesCluster != "" {
			return user, login, "kube_cluster", e.KubernetesCluster, ""
		}
		return user, login, "node", firstNonEmpty(e.ServerID, e.ServerHostname), e.ServerHostname
	case *events.Exec:
		user = principalFromUser(e.UserMetadata)
		login = e.Login
		if e.KubernetesCluster != "" {
			return user, login, "kube_cluster", e.KubernetesCluster, ""
		}
		return user, login, "node", firstNonEmpty(e.ServerID, e.ServerHostname), e.ServerHostname
	case *events.SCP:
		user = principalFromUser(e.UserMetadata)
		return user, e.Login, "node", firstNonEmpty(e.ServerID, e.ServerHostname), e.ServerHostname
	case *events.SFTP:
		user = principalFromUser(e.UserMetadata)
		return user, e.Login, "node", firstNonEmpty(e.ServerID, e.ServerHostname), e.ServerHostname
	case *events.KubeRequest:
		user = principalFromUser(e.UserMetadata)
		cluster := e.KubernetesCluster
		if cluster == "" {
			return user, e.Login, "", "", ""
		}
		// Do not store kubernetes_groups — they are the identity set, not proof of use.
		return user, e.Login, "kube_cluster", cluster, ""
	case *events.DatabaseSessionStart:
		user = principalFromUser(e.UserMetadata)
		db := e.DatabaseService
		if db == "" {
			return user, e.DatabaseUser, "", "", ""
		}
		return user, e.DatabaseUser, "db", db, ""
	case *events.AppSessionStart:
		user = principalFromUser(e.UserMetadata)
		app := e.AppName
		if app == "" {
			app = e.PublicAddr
		}
		return user, e.Login, "app", app, ""
	case *events.WindowsDesktopSessionStart:
		user = principalFromUser(e.UserMetadata)
		desktop := e.DesktopName
		if desktop == "" {
			desktop = e.DesktopAddr
		}
		return user, e.WindowsUser, "windows_desktop", desktop, desktop
	default:
		return "", "", "", "", ""
	}
}

func principalFromUser(u events.UserMetadata) string {
	if u.BotName != "" {
		if strings.HasPrefix(u.User, "bot-") {
			return u.User
		}
		return "bot-" + u.BotName
	}
	if u.Impersonator != "" && strings.HasPrefix(u.Impersonator, "bot-") {
		return u.Impersonator
	}
	if u.User != "" {
		return u.User
	}
	return u.Impersonator
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

func (a *activityAggregator) build(
	window string, days int, from, to, oldestUsed, logStart time.Time,
	scanned, max int, partial bool, partialReason string,
) *snapshot.Activity {
	act := &snapshot.Activity{
		Window:        window,
		WindowDays:    days,
		From:          from.UTC(),
		To:            to.UTC(),
		EventsScanned: scanned,
		MaxEvents:     max,
		Partial:       partial,
	}
	if !logStart.IsZero() {
		act.LogAvailableFrom = logStart.UTC()
		act.EffectiveFrom = logStart.UTC()
		if logStart.After(from.Add(24 * time.Hour)) {
			act.CoverageNote = fmt.Sprintf("audit log available from %s (requested window from %s) — dormancy confidence reduced",
				logStart.Format(time.RFC3339), from.UTC().Format(time.RFC3339))
		}
	} else if !oldestUsed.IsZero() {
		// Fallback when probe returned nothing: do not treat quiet early window as short.
		act.EffectiveFrom = oldestUsed.UTC()
	} else if scanned == 0 {
		act.CoverageNote = "no matching audit events in window"
		act.EffectiveFrom = to.UTC()
	}
	if partial {
		note := "results are partial"
		if partialReason != "" {
			note = partialReason + "; results are partial"
		} else {
			note = fmt.Sprintf("hit max-events cap (%d); results are partial", max)
		}
		if act.CoverageNote != "" {
			act.CoverageNote += "; " + note
		} else {
			act.CoverageNote = note
		}
	}

	for name, u := range a.users {
		ua := snapshot.UserActivity{User: name, EventCount: u.count}
		if u.lastLogin != nil {
			t := u.lastLogin.UTC()
			ua.LastLogin = &t
		}
		if u.lastSeen != nil {
			t := u.lastSeen.UTC()
			ua.LastSeen = &t
		}
		act.Users = append(act.Users, ua)
	}
	sort.Slice(act.Users, func(i, j int) bool { return act.Users[i].User < act.Users[j].User })

	for _, r := range a.res {
		ra := snapshot.ResourceActivity{
			User:     r.user,
			Kind:     r.kind,
			Name:     r.name,
			Hostname: r.host,
			LastSeen: r.last.UTC(),
			Count:    r.count,
			Logins:   setKeys(r.logins),
		}
		act.Resources = append(act.Resources, ra)
	}
	sort.Slice(act.Resources, func(i, j int) bool {
		if act.Resources[i].User != act.Resources[j].User {
			return act.Resources[i].User < act.Resources[j].User
		}
		if act.Resources[i].Kind != act.Resources[j].Kind {
			return act.Resources[i].Kind < act.Resources[j].Kind
		}
		return act.Resources[i].Name < act.Resources[j].Name
	})
	return act
}

func setKeys(m map[string]struct{}) []string {
	if len(m) == 0 {
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
