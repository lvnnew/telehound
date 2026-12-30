package cli

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/lvnnew/telehound/internal/analyze"
	"github.com/lvnnew/telehound/internal/diff"
	"github.com/lvnnew/telehound/internal/notify"
	"github.com/lvnnew/telehound/internal/snapshot"
)

type diffRunFlags struct {
	force          bool
	userFilter     string
	roleFilter     string
	kindFilter     string
	summary        bool
	full           bool
	privilegedOnly bool
	htmlPath       string
	exitCode       bool
	failOnPriv     bool
	notifyChannels string
	notifyOn       string
	notifyEmpty    bool
	notifyDryRun   bool
	quiet          bool // suppress text render (scan --diff may still want output)
}

func validateNotifyEarly(channels, on string, dryRun bool) error {
	if channels == "" {
		return nil
	}
	chs, err := notify.ParseChannels(channels)
	if err != nil {
		return err
	}
	if err := validateNotifyOn(on); err != nil {
		return err
	}
	if !dryRun {
		if err := notify.ResolveCreds(chs); err != nil {
			return err
		}
	}
	return nil
}

func validateNotifyOn(on string) error {
	on = strings.ToLower(strings.TrimSpace(on))
	switch on {
	case "", "all", "privileged":
		return nil
	default:
		if _, ok := analyze.ParseSeverityThreshold(on); !ok {
			return fmt.Errorf("invalid --notify-on %q; valid values: all, privileged, critical, high, medium, low, info", on)
		}
	}
	return nil
}

func runDiffCompare(ctx context.Context, oldPath, newPath string, f diffRunFlags) error {
	if err := validateDiffFlags(f.kindFilter, f.notifyChannels, f.notifyOn); err != nil {
		return err
	}
	if err := validateNotifyEarly(f.notifyChannels, f.notifyOn, f.notifyDryRun); err != nil {
		return err
	}

	oldSnap, err := snapshot.Load(oldPath)
	if err != nil {
		return fmt.Errorf("load old snapshot %q: %w", oldPath, err)
	}
	newSnap, err := snapshot.Load(newPath)
	if err != nil {
		return fmt.Errorf("load new snapshot %q: %w", newPath, err)
	}
	cfg, err := loadRiskConfig()
	if err != nil {
		return err
	}
	opts := diff.Options{
		Force:          f.force,
		User:           f.userFilter,
		Role:           f.roleFilter,
		Kind:           f.kindFilter,
		Summary:        f.summary,
		Full:           f.full,
		PrivilegedOnly: f.privilegedOnly,
		Risks:          cfg.Risks,
	}
	res, err := diff.Compare(oldSnap, newSnap, opts)
	if err != nil {
		return err
	}
	res.OldPath, res.NewPath = oldPath, newPath

	if f.htmlPath != "" {
		file, err := os.Create(f.htmlPath)
		if err != nil {
			return err
		}
		err = diff.WriteHTML(file, res, opts)
		cerr := file.Close()
		if err != nil {
			return err
		}
		if cerr != nil {
			return cerr
		}
		_, _ = fmt.Fprintf(os.Stdout, "wrote %s (%d bytes)\n", f.htmlPath, fileSize(f.htmlPath))
	}

	if !f.quiet {
		if err := renderDiffResult(res, opts); err != nil {
			return err
		}
	}

	var notifyErr error
	if f.notifyChannels != "" {
		channels, err := notify.ParseChannels(f.notifyChannels)
		if err != nil {
			return err
		}
		logs, err := notify.Send(ctx, res, notify.Options{
			Channels:    channels,
			On:          f.notifyOn,
			NotifyEmpty: f.notifyEmpty,
			DryRun:      f.notifyDryRun,
		})
		for _, line := range logs {
			_, _ = fmt.Fprintln(os.Stdout, line)
		}
		notifyErr = err
	}

	gateErr := diffExit(res, f.exitCode, flagFailOn, f.failOnPriv)
	return mergeGateAndNotify(gateErr, notifyErr)
}

func renderDiffResult(res diff.Result, opts diff.Options) error {
	fmtName := strings.ToLower(strings.TrimSpace(flagFormat))
	if fmtName == "" || fmtName == "auto" || fmtName == "compact" || fmtName == "table" || fmtName == "tree" {
		fmtName = "text"
	}
	noColor := !outputOpts().ColorEnabled()
	switch fmtName {
	case "text":
		return diff.RenderText(os.Stdout, res, opts, noColor)
	case "json":
		return diff.RenderJSON(os.Stdout, res)
	case "markdown":
		return diff.RenderMarkdown(os.Stdout, res, opts)
	case "csv":
		return diff.RenderCSV(os.Stdout, res)
	default:
		return fmt.Errorf("invalid --format %q for diff; valid values: text, json, markdown, csv (or auto)", flagFormat)
	}
}

// mergeGateAndNotify prefers the gating exit code when both fail; reports both messages.
func mergeGateAndNotify(gateErr, notifyErr error) error {
	if gateErr == nil && notifyErr == nil {
		return nil
	}
	if gateErr == nil {
		return notifyErr
	}
	if notifyErr == nil {
		return gateErr
	}
	if ec, ok := gateErr.(*ExitCodeError); ok {
		return &ExitCodeError{
			Code: ec.Code,
			Msg:  ec.Msg + "; notify: " + notifyErr.Error(),
		}
	}
	return fmt.Errorf("%v; notify: %w", gateErr, notifyErr)
}
