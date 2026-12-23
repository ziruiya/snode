package config

import (
	"context"
	"fmt"
	"path/filepath"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ziruiya/xboard-node/internal/nlog"
	"github.com/fsnotify/fsnotify"
)

// Watcher reloads the config file on change (debounced) and calls onChange.
type Watcher struct {
	path              string
	debounce          time.Duration
	onChange          func(*Config)
	onChangeInstances func([]*Config)
	watcher           *fsnotify.Watcher

	stopOnce sync.Once
	stopCh   chan struct{}
	stopped  atomic.Bool
	// reloadMu serialises reloads (F-N-03-59) and lets Stop wait for an
	// in-flight reload to finish before returning (F-N-03-62).
	reloadMu sync.Mutex
}

// WatchConfig watches path; invalid reloads are logged and ignored.
// Stop via Stop() or cancel ctx.
func WatchConfig(ctx context.Context, path string, onChange func(*Config)) (*Watcher, error) {
	if onChange == nil {
		return nil, fmt.Errorf("config watcher: onChange callback must not be nil")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}

	fsw, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}

	// Watch parent dir so rename/atomic saves are visible.
	dir := filepath.Dir(absPath)
	if err := fsw.Add(dir); err != nil {
		fsw.Close()
		return nil, err
	}

	w := &Watcher{
		path:     absPath,
		debounce: 1 * time.Second,
		onChange: onChange,
		watcher:  fsw,
		stopCh:   make(chan struct{}),
	}

	go w.loop(ctx)
	nlog.Core().Info("config watcher started", "path", absPath)
	return w, nil
}

// WatchConfigRoot publishes normalized instances after validating their layout.
func WatchConfigRoot(ctx context.Context, path string, onChange func([]*Config)) (*Watcher, error) {
	if onChange == nil {
		return nil, fmt.Errorf("config watcher: onChange callback must not be nil")
	}
	absPath, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}

	fsw, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, err
	}

	dir := filepath.Dir(absPath)
	if err := fsw.Add(dir); err != nil {
		fsw.Close()
		return nil, err
	}

	w := &Watcher{
		path:              absPath,
		debounce:          1 * time.Second,
		onChangeInstances: onChange,
		watcher:           fsw,
		stopCh:            make(chan struct{}),
	}

	go w.loop(ctx)
	nlog.Core().Info("config watcher started", "path", absPath)
	return w, nil
}

func (w *Watcher) loop(ctx context.Context) {
	// F-N-05-07: debounce by generation, not timer.Reset. Reset on an
	// already-fired AfterFunc timer races with its callback and can
	// schedule one extra reload for the same change. Here every event
	// bumps seq and arms a fresh timer; a firing timer reloads only if
	// its generation is still the latest, so one quiet period produces
	// exactly one reload.
	var timerMu sync.Mutex
	var timer *time.Timer
	var seq uint64
	schedule := func() {
		timerMu.Lock()
		defer timerMu.Unlock()
		seq++
		my := seq
		if timer != nil {
			timer.Stop()
		}
		timer = time.AfterFunc(w.debounce, func() {
			timerMu.Lock()
			latest := my == seq
			timerMu.Unlock()
			if latest {
				w.reload()
			}
		})
	}
	defer func() {
		timerMu.Lock()
		if timer != nil {
			timer.Stop()
		}
		timerMu.Unlock()
		w.watcher.Close()
	}()

	for {
		select {
		case <-ctx.Done():
			return
		case <-w.stopCh:
			return

		case ev, ok := <-w.watcher.Events:
			if !ok {
				return
			}
			if filepath.Clean(ev.Name) != w.path {
				continue
			}
			if !ev.Has(fsnotify.Write) && !ev.Has(fsnotify.Create) {
				continue
			}

			schedule()

		case err, ok := <-w.watcher.Errors:
			if !ok {
				return
			}
			nlog.Core().Warn("config watcher error", "error", err)
		}
	}
}

func (w *Watcher) reload() {
	w.reloadMu.Lock()
	defer w.reloadMu.Unlock()
	if w.stopped.Load() {
		return
	}
	if w.onChangeInstances != nil {
		root, err := LoadRoot(w.path)
		var instances []*Config
		if err == nil {
			instances, err = root.NormalizeInstances()
		}
		if err == nil {
			err = ValidateStartupLayout(instances)
		}
		if err != nil {
			nlog.Core().Error("config reload failed, keeping current config", "error", err)
			return
		}
		nlog.Core().Info("config reloaded successfully")
		w.onChangeInstances(instances)
		return
	}
	cfg, err := Load(w.path)
	if err != nil {
		nlog.Core().Error("config reload failed, keeping current config", "error", err)
		return
	}
	nlog.Core().Info("config reloaded successfully")
	w.onChange(cfg)
}

func (w *Watcher) Stop() {
	w.stopped.Store(true)
	w.stopOnce.Do(func() { close(w.stopCh) })
	// F-N-03-62: do not return while a reload is still executing —
	// its callback would fire after the owner has torn down.
	w.reloadMu.Lock()
	w.reloadMu.Unlock()
}
