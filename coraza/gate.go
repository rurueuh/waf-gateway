package main

import (
	"context"
	"errors"
	"runtime"
	"sync"
	"time"

	"golang.org/x/sync/semaphore"
)

const (
	allBodies     = 128 << 20
	projectBodies = 32 << 20
	longestWait   = 5 * time.Second
)

var errBusy = errors.New("too many requests at once")

type share struct{ bodies, slots *semaphore.Weighted }

type gate struct {
	all      share
	mu       sync.Mutex
	projects map[string]share
}

func newGate() *gate {
	return &gate{all: share{semaphore.NewWeighted(allBodies), semaphore.NewWeighted(int64(slots()))}, projects: map[string]share{}}
}

func slots() int { return max(2, runtime.NumCPU()/2) }

func (g *gate) of(project string) share {
	g.mu.Lock()
	defer g.mu.Unlock()
	s, ok := g.projects[project]
	if !ok {
		s = share{semaphore.NewWeighted(projectBodies), semaphore.NewWeighted(int64(max(1, slots()/2)))}
		g.projects[project] = s
	}
	return s
}

func take(own, all *semaphore.Weighted, n int64) (func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), longestWait)
	defer cancel()
	if own.Acquire(ctx, n) != nil {
		return nil, errBusy
	}
	if all.Acquire(ctx, n) != nil {
		own.Release(n)
		return nil, errBusy
	}
	return func() { all.Release(n); own.Release(n) }, nil
}

func (g *gate) holdBody(project string, bytes int) (func(), error) {
	return take(g.of(project).bodies, g.all.bodies, int64(max(bytes, 1)))
}

func (g *gate) run(project string, work func() error) error {
	free, err := take(g.of(project).slots, g.all.slots, 1)
	if err != nil {
		return err
	}
	defer free()
	return work()
}
