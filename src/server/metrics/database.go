package metrics

import (
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var databaseWriteMetrics = struct {
	sync.RWMutex
	busyTotal uint64
	count     uint64
	sum       float64
	buckets   map[float64]uint64
}{buckets: make(map[float64]uint64)}

var databaseWaitBuckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}

// RecordDatabaseWrite records the time spent waiting for a SQLite write handle
// and lock, plus the busy errors that triggered retries.
func RecordDatabaseWrite(wait time.Duration, retries uint64) {
	seconds := wait.Seconds()
	databaseWriteMetrics.Lock()
	defer databaseWriteMetrics.Unlock()
	databaseWriteMetrics.busyTotal += retries
	databaseWriteMetrics.count++
	databaseWriteMetrics.sum += seconds
	for _, bound := range databaseWaitBuckets {
		if seconds <= bound {
			databaseWriteMetrics.buckets[bound]++
		}
	}
}

func writeDatabaseMetrics(sb *strings.Builder) {
	databaseWriteMetrics.RLock()
	defer databaseWriteMetrics.RUnlock()
	name := "tachyonci_db_busy_total"
	fmt.Fprintf(sb, "# HELP %s SQLite writes retried after a busy or locked error\n", name)
	fmt.Fprintf(sb, "# TYPE %s counter\n", name)
	fmt.Fprintf(sb, "%s %d\n\n", name, databaseWriteMetrics.busyTotal)

	name = "tachyonci_db_write_wait_seconds"
	fmt.Fprintf(sb, "# HELP %s Time spent waiting for the SQLite write handle and lock\n", name)
	fmt.Fprintf(sb, "# TYPE %s histogram\n", name)
	buckets := append([]float64(nil), databaseWaitBuckets...)
	sort.Float64s(buckets)
	for _, bound := range buckets {
		fmt.Fprintf(sb, "%s_bucket{le=\"%s\"} %d\n", name, formatMetricFloat(bound), databaseWriteMetrics.buckets[bound])
	}
	fmt.Fprintf(sb, "%s_bucket{le=\"+Inf\"} %d\n", name, databaseWriteMetrics.count)
	fmt.Fprintf(sb, "%s_sum %s\n", name, formatMetricFloat(databaseWriteMetrics.sum))
	fmt.Fprintf(sb, "%s_count %d\n\n", name, databaseWriteMetrics.count)
}

func formatMetricFloat(value float64) string {
	return strconv.FormatFloat(value, 'f', -1, 64)
}
