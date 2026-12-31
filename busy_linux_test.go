package placebo

import (
	"testing"
	"time"
)

func TestProcessorTime(t *testing.T) {
	idle, all, count := processorTime()
	time.Sleep(100 * time.Millisecond)
	idle2, all2, _ := processorTime()
	if count < 1 || all <= 0 || idle > all || all2 <= all || idle2 < idle {
		t.Errorf("%d processors, %v of %v, then %v of %v", count, idle, all, idle2, all2)
	}
}
