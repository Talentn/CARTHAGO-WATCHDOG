package oracle

// Dropped is the number of scoring events the engine did not take because its queue was
// full. A session that lost events is scored on what arrived; the count is for the
// operator's metrics.
func (e *Engine) Dropped() uint64 { return e.dropped.Load() }

// Queued is the number of scoring events waiting, and QueueSize the most the queue holds.
func (e *Engine) Queued() int    { return len(e.events) }
func (e *Engine) QueueSize() int { return cap(e.events) }
