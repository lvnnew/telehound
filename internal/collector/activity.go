package collector

import (
	"context"
	"errors"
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
	"port", // port forwarding — user activity; node id often absent in this API
	"db.session.start",
	"app.session.start",
	"windows.desktop.session.start",
}

var kubeActivityEventTypes = []string{"kube.request"}

// ActivityOptions controls audit-log aggregation during scan.
type ActivityOptions struct {
	Window        time.Duration
	WindowStr     string
	MaxEvents     int           // core event budget
	MaxKubeEvents int           // separate kube.request budget (0 = MaxEvents/2)
	TimeBudget    time.Duration // 0 = 2m; on exceed mark partial, do not fail
	Progress      io.Writer     // nil = auto (stderr if TTY)
	Now           time.Time
}

const defaultMaxEvents = 500_000
const pageSize = 1000
const defaultTimeBudget = 2 * time.Minute
const probeTimeout = 10 * time.Second
const nearFromSlack = 24 * time.Hour

type streamScanResult struct {
	scanned       int
	oldest        time.Time
	hitCap        bool
	timedOut      bool
	repeatedKey   bool
	err           error
	firstPageFail bool // true when error on first SearchEvents of this stream
}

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

	// Collection time budget is independent of the coverage probe.
	deadline := time.Now().Add(opt.TimeBudget)
	coreShare, kubeShare := splitTimeBudget(opt.TimeBudget)
	coreDeadline := time.Now().Add(coreShare)
	if coreDeadline.After(deadline) {
		coreDeadline = deadline
	}
	kubeDeadline := deadline // kube gets remaining wall time after core (or its share if core finishes early)

	agg := newActivityAggregator()

	coreRes := c.scanEventStream(ctx, from, to, coreActivityEventTypes, opt.MaxEvents, coreDeadline, agg, progress, "core")
	if err := firstPageHardFail(coreRes); err != nil {
		return err
	}
	if errors.Is(coreRes.err, context.Canceled) || (coreRes.err != nil && errors.Is(ctx.Err(), context.Canceled)) {
		return coreRes.err
	}

	// Kube still runs even if core hit its event/time cap.
	if time.Now().Before(deadline) {
		remaining := time.Until(deadline)
		if remaining > kubeShare {
			remaining = kubeShare
		}
		if remaining < time.Second {
			remaining = time.Second
		}
		kubeDeadline = time.Now().Add(remaining)
		if kubeDeadline.After(deadline) {
			kubeDeadline = deadline
		}
	}
	kubeRes := c.scanEventStream(ctx, from, to, kubeActivityEventTypes, opt.MaxKubeEvents, kubeDeadline, agg, progress, "kube.request")
	if err := firstPageHardFail(kubeRes); err != nil {
		return err
	}
	if errors.Is(kubeRes.err, context.Canceled) || (kubeRes.err != nil && errors.Is(ctx.Err(), context.Canceled)) {
		return kubeRes.err
	}

	eventsScanned := coreRes.scanned + kubeRes.scanned
	oldestUsed := earliestNonZero(coreRes.oldest, kubeRes.oldest)

	var partialReasons []string
	corePartial := coreRes.hitCap || coreRes.timedOut || coreRes.repeatedKey || (coreRes.err != nil)
	kubePartial := kubeRes.hitCap || kubeRes.timedOut || kubeRes.repeatedKey || (kubeRes.err != nil)
	if coreRes.hitCap {
		partialReasons = append(partialReasons, "hit core event cap")
	}
	if coreRes.timedOut {
		partialReasons = append(partialReasons, "core time budget exceeded")
	}
	if coreRes.repeatedKey {
		partialReasons = append(partialReasons, "core pagination repeated next key")
	}
	if coreRes.err != nil {
		partialReasons = append(partialReasons, "core search: "+activityErrShort(coreRes.err))
	}
	if kubeRes.hitCap {
		partialReasons = append(partialReasons, "hit kube.request event cap")
	}
	if kubeRes.timedOut {
		partialReasons = append(partialReasons, "kube.request time budget exceeded")
	}
	if kubeRes.repeatedKey {
		partialReasons = append(partialReasons, "kube.request pagination repeated next key")
	}
	if kubeRes.err != nil {
		partialReasons = append(partialReasons, "kube.request search: "+activityErrShort(kubeRes.err))
	}
	partial := corePartial || kubePartial
	partialReason := strings.Join(partialReasons, "; ")

	// Coverage probe after collection, with its own short timeout — skip when
	// collected events already reach near the window start.
	var logStart time.Time
	if !eventsReachNearFrom(oldestUsed, from) {
		ls, probeErr := c.probeLogCoverage(ctx, from, to)
		if probeErr != nil {
			if isPermissionDenied(probeErr) && eventsScanned == 0 {
				return mapActivityError(probeErr)
			}
			// Probe failure does not fail the scan when we already have aggregates.
			if progress != nil {
				_, _ = fmt.Fprintf(progress, "activity: coverage probe skipped (%s)\n", activityErrShort(probeErr))
			}
		} else {
			logStart = ls
		}
	} else {
		logStart = from // covered from window start
	}

	act := agg.build(windowStr, snapshot.WindowDaysApprox(opt.Window), from, to, oldestUsed, logStart, eventsScanned, opt.MaxEvents, partial, partialReason)
	act.CorePartial = corePartial
	act.KubePartial = kubePartial
	act.CoreScanned = coreRes.scanned
	act.KubeScanned = kubeRes.scanned
	snap.Activity = act
	if progress != nil {
		note := fmt.Sprintf("activity: %s window, %d events (core %d, kube %d)", windowStr, eventsScanned, coreRes.scanned, kubeRes.scanned)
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

func splitTimeBudget(total time.Duration) (core, kube time.Duration) {
	if total <= 0 {
		return defaultTimeBudget * 3 / 5, defaultTimeBudget * 2 / 5
	}
	core = total * 3 / 5
	kube = total - core
	minShare := 15 * time.Second
	if total >= 2*minShare {
		if core < minShare {
			core = minShare
			kube = total - core
		}
		if kube < minShare {
			kube = minShare
			core = total - kube
		}
	}
	return core, kube
}

func firstPageHardFail(r streamScanResult) error {
	if r.err == nil {
		return nil
	}
	if errors.Is(r.err, context.Canceled) {
		return r.err
	}
	if r.firstPageFail && isPermissionDenied(r.err) {
		return mapActivityError(r.err)
	}
	return nil
}

func activityErrShort(err error) string {
	if err == nil {
		return ""
	}
	if st, ok := status.FromError(trace.Unwrap(err)); ok {
		return st.Message()
	}
	return err.Error()
}

func earliestNonZero(a, b time.Time) time.Time {
	switch {
	case a.IsZero():
		return b
	case b.IsZero():
		return a
	case a.Before(b):
		return a
	default:
		return b
	}
}

func eventsReachNearFrom(oldest, from time.Time) bool {
	if oldest.IsZero() || from.IsZero() {
		return false
	}
	return !oldest.After(from.Add(nearFromSlack))
}

// probeLogCoverage checks whether the audit log covers the window start.
// Cheap probe: [from-7d, from+1d] ascending limit 1 (~10s timeout).
// If empty, finds the oldest event inside the window only.
func (c *Collector) probeLogCoverage(ctx context.Context, from, to time.Time) (time.Time, error) {
	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	tol := nearFromSlack
	probeFrom := from.Add(-7 * 24 * time.Hour)
	probeTo := from.Add(tol)
	if probeTo.After(to) {
		probeTo = to
	}
	batch, _, err := c.Client.SearchEvents(
		probeCtx, probeFrom, probeTo, defaults.Namespace, nil, 1, types.EventOrderAscending, "",
	)
	if err != nil {
		return time.Time{}, err
	}
	if len(batch) > 0 {
		t := batch[0].GetTime().UTC()
		// Event in [from-7d, from+tol] means log was available at/near window start.
		if !t.After(from.Add(tol)) {
			return from.UTC(), nil // treat as covering the window
		}
		return t, nil
	}

	// No event near window start — find oldest inside the window.
	probeCtx2, cancel2 := context.WithTimeout(ctx, probeTimeout)
	defer cancel2()
	batch, _, err = c.Client.SearchEvents(
		probeCtx2, from, to, defaults.Namespace, nil, 1, types.EventOrderAscending, "",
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
) streamScanResult {
	var res streamScanResult
	if budget <= 0 {
		return res
	}
	if time.Now().After(deadline) {
		res.timedOut = true
		return res
	}

	startKey := ""
	firstPage := true
	for {
		if err := ctx.Err(); err != nil {
			res.err = err
			return res
		}
		remainWall := time.Until(deadline)
		if remainWall <= 0 {
			res.timedOut = true
			return res
		}
		remaining := budget - res.scanned
		if remaining <= 0 {
			res.hitCap = true
			return res
		}
		limit := pageSize
		if limit > remaining {
			limit = remaining
		}

		pageCtx, cancel := context.WithTimeout(ctx, remainWall)
		batch, next, searchErr := c.Client.SearchEvents(
			pageCtx, from, to, defaults.Namespace, eventTypes, limit,
			types.EventOrderDescending, startKey,
		)
		cancel()
		if searchErr != nil {
			if errors.Is(searchErr, context.Canceled) || errors.Is(ctx.Err(), context.Canceled) {
				res.err = context.Canceled
				if firstPage {
					res.firstPageFail = true
				}
				return res
			}
			if errors.Is(searchErr, context.DeadlineExceeded) ||
				(status.Code(trace.Unwrap(searchErr)) == codes.DeadlineExceeded) ||
				pageCtx.Err() == context.DeadlineExceeded {
				res.timedOut = true
				return res
			}
			res.err = searchErr
			if firstPage {
				res.firstPageFail = true
			}
			return res
		}
		firstPage = false

		for _, ev := range batch {
			// Cap counts every fetched event, not only successful ones.
			res.scanned++
			if eventSuccessful(ev) {
				t := ev.GetTime().UTC()
				if !t.IsZero() {
					if res.oldest.IsZero() || t.Before(res.oldest) {
						res.oldest = t
					}
					agg.ingest(ev)
				}
			}
			if res.scanned >= budget {
				res.hitCap = true
				break
			}
		}
		if progress != nil && res.scanned > 0 && res.scanned%5000 < pageSize {
			_, _ = fmt.Fprintf(progress, "activity[%s]: scanned %d…\n", label, res.scanned)
		}
		if res.hitCap {
			return res
		}
		if next == "" {
			return res
		}
		if next == startKey {
			res.repeatedKey = true
			return res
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
	switch e := ev.(type) {
	case *events.UserLogin:
		return e.Success
	case *events.DatabaseSessionStart:
		return e.Success
	case *events.WindowsDesktopSessionStart:
		return e.Success
	case *events.PortForward:
		return e.Success && !codeFailed(e.GetCode())
	case *events.KubeRequest:
		// 404 still proves API access to the cluster; reject auth failures.
		if e.ResponseCode == 401 || e.ResponseCode == 403 {
			return false
		}
		if e.ResponseCode == 404 {
			return true
		}
		return e.ResponseCode >= 200 && e.ResponseCode < 400
	case *events.Exec:
		// Non-zero exit (e.g. grep → 1) is still usage unless the event code failed.
		return !codeFailed(e.GetCode())
	case *events.SFTP, *events.SCP:
		// Transport/command errors after a session was established still count as usage.
		return !codeFailed(ev.GetCode())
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
	case *events.PortForward:
		user = principalFromUser(e.UserMetadata)
		login = e.Login
		if e.KubernetesCluster != "" {
			return user, login, "kube_cluster", e.KubernetesCluster, ""
		}
		// This API's PortForward has no ServerMetadata — still counts as user activity.
		return user, login, "", "", ""
	case *events.KubeRequest:
		user = principalFromUser(e.UserMetadata)
		cluster := e.KubernetesCluster
		if cluster == "" {
			return user, e.Login, "", "", ""
		}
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
		act.EffectiveFrom = oldestUsed.UTC()
	} else if scanned == 0 {
		act.CoverageNote = "no matching audit events in window"
		act.EffectiveFrom = to.UTC()
	}
	if partial {
		var note string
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
