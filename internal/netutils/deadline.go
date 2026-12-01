package netutils

import (
	"context"
	"sync"
	"time"
)

// Deadline is a movable instant whose context ends once it passes, as a conn's read or write deadline does.
type Deadline struct {
	mu      sync.Mutex
	ctx     context.Context
	cancel  context.CancelFunc
	timer   *time.Timer
	stopped bool
}

func NewDeadline() *Deadline {
	d := &Deadline{}
	d.ctx, d.cancel = context.WithCancel(context.Background())
	return d
}

// Context ends when the deadline passes; moving the deadline keeps it unless it already ended.
func (d *Deadline) Context() context.Context {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.ctx
}

// Set moves the deadline to t; the zero time clears it.
func (d *Deadline) Set(t time.Time) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.stopped {
		return
	}
	d.stopTimer()
	if d.ctx.Err() != nil {
		d.ctx, d.cancel = context.WithCancel(context.Background())
	}
	switch wait := time.Until(t); {
	case t.IsZero():
	case wait > 0:
		d.timer = time.AfterFunc(wait, d.cancel)
	default:
		d.cancel()
	}
}

// Stop ends the context for good, as closing a conn ends what blocks on it; a later Set moves nothing.
func (d *Deadline) Stop() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.stopped = true
	d.stopTimer()
	d.cancel()
}

func (d *Deadline) stopTimer() {
	if d.timer != nil && !d.timer.Stop() {
		<-d.ctx.Done() // the timer has fired: wait until it has ended the context
	}
	d.timer = nil
}
