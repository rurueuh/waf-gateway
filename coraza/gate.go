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
	largeBody     = 16 << 10
	longestWait   = 5 * time.Second
	largeWait     = 20 * time.Second
)

var errBusy = errors.New("too many requests at once")

type share struct{ bodies, slots, large *semaphore.Weighted }

type gate struct {
	slots    int
	all      share
	mu       sync.Mutex
	projects map[string]share
}

func newGate() *gate { return gateOf(max(2, runtime.NumCPU()/2)) }

func gateOf(slots int) *gate {
	return &gate{slots: slots, all: share{semaphore.NewWeighted(allBodies), semaphore.NewWeighted(int64(slots)), semaphore.NewWeighted(int64(slots / 2))}, projects: map[string]share{}}
}

func (g *gate) of(project string) share {
	g.mu.Lock()
	defer g.mu.Unlock()
	s, ok := g.projects[project]
	if !ok {
		s = share{semaphore.NewWeighted(projectBodies), semaphore.NewWeighted(int64(max(2, g.slots/2))), semaphore.NewWeighted(1)}
		g.projects[project] = s
	}
	return s
}

func take(own, all *semaphore.Weighted, n int64, wait time.Duration) (func(), error) {
	ctx, cancel := context.WithTimeout(context.Background(), wait)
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
	if bytes <= largeBody {
		return func() {}, nil
	}
	return take(g.of(project).bodies, g.all.bodies, int64(bytes), largeWait)
}

func (g *gate) run(project string, body int, work func() error) error {
	if body > largeBody {
		free, err := take(g.of(project).large, g.all.large, 1, largeWait)
		if err != nil {
			return err
		}
		defer free()
	}
	free, err := take(g.of(project).slots, g.all.slots, 1, longestWait)
	if err != nil {
		return err
	}
	defer free()
	return work()
}
