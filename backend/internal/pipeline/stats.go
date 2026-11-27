package pipeline

// Queued is the number of heartbeats and gameplay batches waiting for the worker, and
// QueueSize the most the queue holds. Together with Dropped they tell an operator how
// close the analysis is to refusing work: a heartbeat that finds the queue full is
// acknowledged and not analysed, a gameplay batch is answered "busy" and sent again.
func (p *Pipeline) Queued() int    { return len(p.q) }
func (p *Pipeline) QueueSize() int { return cap(p.q) }
