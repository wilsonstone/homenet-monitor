package store

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"time"

	"homenet-monitor/internal/model"
)

// BatchWriter buffers probe results in memory and flushes them in transactions
// to minimize SQLite write amplification and disk IOPS.
type BatchWriter struct {
	sinks     []MetricSink
	flushSec  int
	maxBatch  int
	mu        sync.Mutex
	icmpBuf   []model.ICMPMetric
	tcpBuf    []model.TCPMetric
	dnsBuf    []model.DNSMetric
	httpBuf   []model.HTTPMetric
	flushCh   chan struct{}
	stopCh    chan struct{}
	closeOnce sync.Once
	wg        sync.WaitGroup
	flushed   atomic.Int64
	writeErrs atomic.Int64
}

func NewBatchWriter(flushSec, maxBatch int, sinks ...MetricSink) *BatchWriter {
	if flushSec <= 0 {
		flushSec = 2
	}
	if maxBatch <= 0 {
		maxBatch = 200
	}
	bw := &BatchWriter{
		sinks:    sinks,
		flushSec: flushSec,
		maxBatch: maxBatch,
		flushCh:  make(chan struct{}, 1),
		stopCh:   make(chan struct{}),
	}
	bw.wg.Add(1)
	go bw.loop()
	return bw
}

func (b *BatchWriter) EnqueueICMP(m model.ICMPMetric) {
	b.mu.Lock()
	b.icmpBuf = append(b.icmpBuf, m)
	need := b.totalLocked() >= b.maxBatch
	b.mu.Unlock()
	if need {
		b.triggerFlush()
	}
}

func (b *BatchWriter) EnqueueTCP(m model.TCPMetric) {
	b.mu.Lock()
	b.tcpBuf = append(b.tcpBuf, m)
	need := b.totalLocked() >= b.maxBatch
	b.mu.Unlock()
	if need {
		b.triggerFlush()
	}
}

func (b *BatchWriter) EnqueueDNS(m model.DNSMetric) {
	b.mu.Lock()
	b.dnsBuf = append(b.dnsBuf, m)
	need := b.totalLocked() >= b.maxBatch
	b.mu.Unlock()
	if need {
		b.triggerFlush()
	}
}

func (b *BatchWriter) EnqueueHTTP(m model.HTTPMetric) {
	b.mu.Lock()
	b.httpBuf = append(b.httpBuf, m)
	need := b.totalLocked() >= b.maxBatch
	b.mu.Unlock()
	if need {
		b.triggerFlush()
	}
}

func (b *BatchWriter) QueueDepth() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.totalLocked()
}

func (b *BatchWriter) Stats() (flushed int64, errs int64) {
	return b.flushed.Load(), b.writeErrs.Load()
}

func (b *BatchWriter) totalLocked() int {
	return len(b.icmpBuf) + len(b.tcpBuf) + len(b.dnsBuf) + len(b.httpBuf)
}

func (b *BatchWriter) triggerFlush() {
	select {
	case b.flushCh <- struct{}{}:
	default:
	}
}

func (b *BatchWriter) loop() {
	defer b.wg.Done()
	ticker := time.NewTicker(time.Duration(b.flushSec) * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ticker.C:
			b.Flush(context.Background())
		case <-b.flushCh:
			b.Flush(context.Background())
		case <-b.stopCh:
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			b.Flush(ctx)
			cancel()
			return
		}
	}
}

// Flush immediately drains all buffers to all configured sinks.
func (b *BatchWriter) Flush(ctx context.Context) {
	b.mu.Lock()
	icmpRows := b.icmpBuf
	tcpRows := b.tcpBuf
	dnsRows := b.dnsBuf
	httpRows := b.httpBuf
	b.icmpBuf = nil
	b.tcpBuf = nil
	b.dnsBuf = nil
	b.httpBuf = nil
	b.mu.Unlock()

	total := len(icmpRows) + len(tcpRows) + len(dnsRows) + len(httpRows)
	if total == 0 {
		return
	}
	for _, sink := range b.sinks {
		if len(icmpRows) > 0 {
			if err := sink.WriteICMPBatch(ctx, icmpRows); err != nil {
				b.writeErrs.Add(1)
				slog.Error("flush icmp batch failed", "count", len(icmpRows), "err", err)
			}
		}
		if len(tcpRows) > 0 {
			if err := sink.WriteTCPBatch(ctx, tcpRows); err != nil {
				b.writeErrs.Add(1)
				slog.Error("flush tcp batch failed", "count", len(tcpRows), "err", err)
			}
		}
		if len(dnsRows) > 0 {
			if err := sink.WriteDNSBatch(ctx, dnsRows); err != nil {
				b.writeErrs.Add(1)
				slog.Error("flush dns batch failed", "count", len(dnsRows), "err", err)
			}
		}
		if len(httpRows) > 0 {
			if err := sink.WriteHTTPBatch(ctx, httpRows); err != nil {
				b.writeErrs.Add(1)
				slog.Error("flush http batch failed", "count", len(httpRows), "err", err)
			}
		}
	}
	b.flushed.Add(int64(total))
}

func (b *BatchWriter) Close() {
	b.closeOnce.Do(func() {
		close(b.stopCh)
		b.wg.Wait()
	})
}
