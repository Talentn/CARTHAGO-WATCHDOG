package pipeline

// Queued is the number of ordinary heartbeats and gameplay batches waiting for the worker,
// and QueueSize the most the main queue holds. Together with Dropped they tell an operator
// how close the analysis is to refusing work: an ordinary heartbeat that finds the main
// queue full is acknowledged and not analysed, a gameplay batch is answered "busy" and sent
// again, and a heartbeat carrying findings uses the separate priority queue below.
func (p *Pipeline) Queued() int            { return len(p.q) }
func (p *Pipeline) QueueSize() int         { return cap(p.q) }
func (p *Pipeline) FindingsQueued() int    { return len(p.prio) }
func (p *Pipeline) FindingsQueueSize() int { return cap(p.prio) }
