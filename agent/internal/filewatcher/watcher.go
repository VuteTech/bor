// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Vute Tech LTD
// Copyright (C) 2026 Bor contributors

// Package filewatcher monitors Bor-managed files and triggers a callback when
// they are modified or removed by an external process. The watcher watches
// the parent directories of managed files so that atomic renames (used by
// WriteFileAtomically) are detected correctly.
package filewatcher

import (
	"context"
	"fmt"
	"log"
	"path/filepath"
	"sync"
	"time"

	"github.com/fsnotify/fsnotify"
)

// FileWatcher monitors a dynamic set of file paths and invokes onTampered
// when one of them is modified or removed by an external process.
//
// The watcher suppresses events caused by Bor's own atomic writes:
// call Suppress before writing so that the resulting inotify events
// (a temp-file creation followed by a rename into place) are silently
// ignored for the configured duration.
type FileWatcher struct {
	watcher    *fsnotify.Watcher
	mu         sync.Mutex
	managed    map[string]bool      // clean absolute paths currently under management
	suppress   map[string]time.Time // ignore events for path until this time
	dirs       map[string]*dirState // parent directories of managed files
	onTampered func(path string)
}

// dirState is one parent directory of managed files. A directory that does
// not exist yet (the first policy of a type creates it) cannot be watched;
// SetManaged retries it until the watch succeeds.
type dirState struct {
	refs    int  // managed files in the directory
	watched bool // the OS watch is in place
	failed  bool // the last attempt failed and was logged
}

// New creates a FileWatcher. onTampered is called in a new goroutine whenever
// a managed file is modified or removed by an external process.
func New(onTampered func(path string)) (*FileWatcher, error) {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return nil, fmt.Errorf("filewatcher: %w", err)
	}
	return &FileWatcher{
		watcher:    w,
		managed:    make(map[string]bool),
		suppress:   make(map[string]time.Time),
		dirs:       make(map[string]*dirState),
		onTampered: onTampered,
	}, nil
}

// SetManaged atomically replaces the current set of watched file paths.
// Parent directories are added to or removed from the OS watcher as needed.
// Empty strings in paths are silently ignored.
func (fw *FileWatcher) SetManaged(paths []string) {
	fw.mu.Lock()
	defer fw.mu.Unlock()

	desired := make(map[string]bool, len(paths))
	for _, p := range paths {
		if p != "" {
			desired[filepath.Clean(p)] = true
		}
	}

	// Unwatch directories that no longer have managed files.
	for p := range fw.managed {
		if !desired[p] {
			fw.unrefDir(filepath.Dir(p))
		}
	}
	// Watch directories for newly managed files.
	for p := range desired {
		if !fw.managed[p] {
			fw.refDir(filepath.Dir(p))
		}
	}
	fw.managed = desired

	// Retry directories that did not exist on an earlier call; the sync
	// that calls SetManaged has usually just created them.
	for dir, st := range fw.dirs {
		if !st.watched {
			fw.watchDir(dir, st)
		}
	}
}

// Suppress instructs the watcher to ignore events for the given paths for
// duration d. Call this before any Bor-initiated file write to avoid
// re-triggering a restore from the agent's own writes. A window already
// open for a path is only ever extended: a sync that runs for a long
// time keeps its window even when another policy type's sync asks for the
// usual short one in the meantime. Empty strings in paths are silently
// ignored.
func (fw *FileWatcher) Suppress(paths []string, d time.Duration) {
	fw.setSuppress(paths, time.Now().Add(d), false)
}

// SuppressReset is Suppress for the end of a long run: it shortens the
// window of the given paths to d from now, whatever was set before.
func (fw *FileWatcher) SuppressReset(paths []string, d time.Duration) {
	fw.setSuppress(paths, time.Now().Add(d), true)
}

func (fw *FileWatcher) setSuppress(paths []string, until time.Time, force bool) {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	for _, p := range paths {
		if p == "" {
			continue
		}
		key := filepath.Clean(p)
		if !force {
			if existing, ok := fw.suppress[key]; ok && existing.After(until) {
				continue
			}
		}
		fw.suppress[key] = until
	}
}

// Run processes fsnotify events until ctx is cancelled.
// It should be started in a dedicated goroutine.
func (fw *FileWatcher) Run(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case event, ok := <-fw.watcher.Events:
			if !ok {
				return
			}
			fw.handleEvent(event)
		case err, ok := <-fw.watcher.Errors:
			if !ok {
				return
			}
			log.Printf("filewatcher: error: %v", err)
		}
	}
}

// Close releases the underlying OS watcher resources.
func (fw *FileWatcher) Close() error {
	return fw.watcher.Close()
}

func (fw *FileWatcher) refDir(dir string) {
	st, ok := fw.dirs[dir]
	if !ok {
		st = &dirState{}
		fw.dirs[dir] = st
	}
	st.refs++
	if !st.watched {
		fw.watchDir(dir, st)
	}
}

// watchDir adds the OS watch for dir. A failure is logged once until the
// watch succeeds.
func (fw *FileWatcher) watchDir(dir string, st *dirState) {
	if err := fw.watcher.Add(dir); err != nil {
		if !st.failed {
			log.Printf("filewatcher: cannot watch directory %s yet: %v", dir, err)
			st.failed = true
		}
		return
	}
	st.watched = true
	st.failed = false
	log.Printf("filewatcher: watching directory %s", dir)
}

func (fw *FileWatcher) unrefDir(dir string) {
	st, ok := fw.dirs[dir]
	if !ok {
		return
	}
	st.refs--
	if st.refs > 0 {
		return
	}
	delete(fw.dirs, dir)
	if st.watched {
		_ = fw.watcher.Remove(dir)
		log.Printf("filewatcher: stopped watching directory %s", dir)
	}
}

// watching reports whether the OS watch for dir is in place.
func (fw *FileWatcher) watching(dir string) bool {
	fw.mu.Lock()
	defer fw.mu.Unlock()
	st, ok := fw.dirs[dir]
	return ok && st.watched
}

func (fw *FileWatcher) handleEvent(event fsnotify.Event) {
	// React to writes, atomic renames into place (Create = MOVED_TO),
	// removals, and renames away (Rename = MOVED_FROM): a managed file that
	// is moved out of its directory is gone like a removed one.
	if event.Op&(fsnotify.Write|fsnotify.Create|fsnotify.Remove|fsnotify.Rename) == 0 {
		return
	}

	path := filepath.Clean(event.Name)
	now := time.Now()

	fw.mu.Lock()
	var tampered []string
	if fw.managed[path] && !now.Before(fw.suppress[path]) {
		tampered = append(tampered, path)
	}
	// A watched directory that was removed or moved away takes its watch
	// along, and a directory created in its place is not watched. The
	// watch is given up here and set again by SetManaged, which the sync
	// that restores the files calls.
	if st, ok := fw.dirs[path]; ok && event.Op&(fsnotify.Remove|fsnotify.Rename) != 0 {
		if st.watched {
			_ = fw.watcher.Remove(path) // gone already when the directory was removed
			st.watched = false
		}
		fw.watchDir(path, st)
		for file := range fw.managed {
			if filepath.Dir(file) == path && !now.Before(fw.suppress[file]) {
				tampered = append(tampered, file)
			}
		}
	}
	fw.mu.Unlock()

	for _, file := range tampered {
		log.Printf("filewatcher: external modification detected: %s (%s)", file, event.Op)
		go fw.onTampered(file)
	}
}
