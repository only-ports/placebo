package placebo

import (
	"bytes"
	"os"
	"strconv"
	"sync"
	"time"
)

const (
	busyFor  = 300 * time.Millisecond // is watched
	busyLeft = 0.3                    // of one processor, all together
	busyKept = time.Second            // an answer is good for so long
)

var busy struct {
	mu sync.Mutex
	at time.Time
	is bool
}

// isProcessorBusy tells whether the machine has next to nothing left for more work. It takes a moment.
var isProcessorBusy = func() bool {
	busy.mu.Lock()
	defer busy.mu.Unlock()
	if time.Since(busy.at) < busyKept {
		return busy.is
	}
	idle, all, count := processorTime()
	time.Sleep(busyFor)
	idle2, all2, _ := processorTime()
	busy.at, busy.is = time.Now(), all2 > all && (idle2-idle)/(all2-all)*float64(count) < busyLeft
	return busy.is
}

// processorTime reads how much time all processors have spent, and how much of it with nothing to do.
func processorTime() (idle, all float64, count int) {
	b, _ := os.ReadFile("/proc/stat")
	for line := range bytes.Lines(b) {
		if !bytes.HasPrefix(line, []byte("cpu")) {
			break
		}
		f := bytes.Fields(line)
		if string(f[0]) != "cpu" {
			count++
			continue
		}
		for i, x := range f[1:min(len(f), 9)] { // the rest is counted in these already
			n, _ := strconv.ParseFloat(string(x), 64)
			all += n
			if i == 3 || i == 4 { // idle, and waiting for a disk
				idle += n
			}
		}
	}
	return idle, all, count
}
