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

// Event types that prove successful resource usage. Strings match Teleport
// audit log type names (teleport/api types/events).
var activityEventTypes = []string{
	"user.login",
	"session.start",
	"exec",
	"scp",
	"sftp",
	"kube.request",
	"db.session.start",
	"app.session.start",
	"windows.desktop.session.start",
}

// ActivityOptions controls audit-log aggregation during scan.
type ActivityOptions struct {
	Window    time.Duration
	WindowStr string
	MaxEvents int
	Progress  io.Writer // nil = auto (stderr if TTY)
	Now       time.Time
}

const defaultMaxEvents = 500_000
const pageSize = 1000

// CollectActivity streams SearchEvents and stores aggregates on snap.Activity.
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

	agg := newActivityAggregator()
	var (
		startKey      string
		eventsScanned int
		partial       bool
		oldest        time.Time
		newest        time.Time
	)

	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("activity collection cancelled: %w", err)
		}
		limit := pageSize
		remaining := opt.MaxEvents - eventsScanned
		if remaining <= 0 {
			partial = true
			break
		}
		if limit > remaining {
			limit = remaining
		}

		batch, next, err := c.Client.SearchEvents(
			ctx,
			from,
			to,
			defaults.Namespace,
			activityEventTypes,
			limit,
			types.EventOrderAscending,
			startKey,
		)
		if err != nil {
			return mapActivityError(err)
		}
		if len(batch) == 0 {
			break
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
			if newest.IsZero() || t.After(newest) {
				newest = t
			}
			agg.ingest(ev)
			eventsScanned++
			if eventsScanned >= opt.MaxEvents {
				partial = true
				break
			}
		}
		if progress != nil && eventsScanned > 0 && eventsScanned%5000 < pageSize {
			_, _ = fmt.Fprintf(progress, "activity: scanned %d events…\n", eventsScanned)
		}
		if partial || next == "" || next == startKey {
			if next == "" {
				break
			}
			if partial {
				break
			}
			// defensive: avoid infinite loop on sticky key
			if next == startKey {
				break
			}
		}
		startKey = next
		if len(batch) < limit {
			break
		}
	}

	act := agg.build(windowStr, snapshot.WindowDaysApprox(opt.Window), from, to, oldest, eventsScanned, opt.MaxEvents, partial)
	snap.Activity = act
	if progress != nil {
		note := fmt.Sprintf("activity: %s window, %d events", windowStr, eventsScanned)
		if partial {
			note += " (partial — hit --max-events)"
		}
		if act.CoverageNote != "" {
			note += "; " + act.CoverageNote
		}
		_, _ = fmt.Fprintln(progress, note)
	}
	return nil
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
	switch e := ev.(type) {
	case *events.UserLogin:
		return e.Success
	case *events.DatabaseSessionStart:
		return e.Success
	case *events.WindowsDesktopSessionStart:
		return e.Success
	case *events.KubeRequest:
		// 2xx/3xx prove the API was reached successfully enough to count usage.
		return e.ResponseCode >= 200 && e.ResponseCode < 400
	case *events.Exec:
		// Exit code in CommandMetadata — 0 is success; missing treated as success
		// for session-attached exec that was allowed.
		if e.ExitCode != "" && e.ExitCode != "0" {
			return false
		}
		return true
	default:
		// session.start / app / scp / sftp: emitted on allow
		code := ev.GetCode()
		if strings.HasSuffix(code, "E") || strings.HasSuffix(code, "F") {
			return false
		}
		return true
	}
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
	groups                 map[string]struct{}
}

func newActivityAggregator() *activityAggregator {
	return &activityAggregator{
		users: map[string]*userAgg{},
		res:   map[string]*resAgg{},
	}
}

func (a *activityAggregator) ingest(ev events.AuditEvent) {
	user, login, kind, name, host, groups := extractActivity(ev)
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
			groups: map[string]struct{}{},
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
	for _, g := range groups {
		if g != "" {
			ra.groups[g] = struct{}{}
		}
	}
}

func extractActivity(ev events.AuditEvent) (user, login, kind, name, host string, groups []string) {
	switch e := ev.(type) {
	case *events.UserLogin:
		user = principalFromUser(e.UserMetadata)
		login = e.Login
		return user, login, "", "", "", nil
	case *events.SessionStart:
		user = principalFromUser(e.UserMetadata)
		login = e.Login
		if e.KubernetesCluster != "" {
			return user, login, "kube_cluster", e.KubernetesCluster, "", append([]string(nil), e.KubernetesGroups...)
		}
		return user, login, "node", firstNonEmpty(e.ServerID, e.ServerHostname), e.ServerHostname, nil
	case *events.Exec:
		user = principalFromUser(e.UserMetadata)
		login = e.Login
		if e.KubernetesCluster != "" {
			return user, login, "kube_cluster", e.KubernetesCluster, "", append([]string(nil), e.KubernetesGroups...)
		}
		return user, login, "node", firstNonEmpty(e.ServerID, e.ServerHostname), e.ServerHostname, nil
	case *events.SCP:
		user = principalFromUser(e.UserMetadata)
		login = e.Login
		return user, login, "node", firstNonEmpty(e.ServerID, e.ServerHostname), e.ServerHostname, nil
	case *events.SFTP:
		user = principalFromUser(e.UserMetadata)
		login = e.Login
		return user, login, "node", firstNonEmpty(e.ServerID, e.ServerHostname), e.ServerHostname, nil
	case *events.KubeRequest:
		user = principalFromUser(e.UserMetadata)
		login = e.Login
		cluster := e.KubernetesCluster
		if cluster == "" {
			return user, login, "", "", "", nil
		}
		return user, login, "kube_cluster", cluster, "", append([]string(nil), e.KubernetesGroups...)
	case *events.DatabaseSessionStart:
		user = principalFromUser(e.UserMetadata)
		db := e.DatabaseService
		if db == "" {
			db = e.DatabaseName
		}
		return user, e.DatabaseUser, "db", db, "", nil
	case *events.AppSessionStart:
		user = principalFromUser(e.UserMetadata)
		app := e.AppName
		if app == "" {
			app = e.PublicAddr
		}
		return user, e.Login, "app", app, "", nil
	case *events.WindowsDesktopSessionStart:
		user = principalFromUser(e.UserMetadata)
		desktop := e.DesktopName
		if desktop == "" {
			desktop = e.DesktopAddr
		}
		return user, e.WindowsUser, "windows_desktop", desktop, desktop, nil
	default:
		return "", "", "", "", "", nil
	}
}

func principalFromUser(u events.UserMetadata) string {
	// Prefer bot principal when Machine ID fields are present.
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

func (a *activityAggregator) build(window string, days int, from, to, oldest time.Time, scanned, max int, partial bool) *snapshot.Activity {
	act := &snapshot.Activity{
		Window:        window,
		WindowDays:    days,
		From:          from.UTC(),
		To:            to.UTC(),
		EventsScanned: scanned,
		MaxEvents:     max,
		Partial:       partial,
	}
	if !oldest.IsZero() {
		act.EffectiveFrom = oldest
		if oldest.After(from.Add(24 * time.Hour)) {
			act.CoverageNote = fmt.Sprintf("audit log starts %s (requested window from %s) — dormancy confidence reduced",
				oldest.Format(time.RFC3339), from.UTC().Format(time.RFC3339))
		}
	} else if scanned == 0 {
		act.CoverageNote = "no matching audit events in window"
		act.EffectiveFrom = to.UTC()
	}
	if partial {
		note := fmt.Sprintf("hit max-events cap (%d); results are partial", max)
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
			Groups:   setKeys(r.groups),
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
