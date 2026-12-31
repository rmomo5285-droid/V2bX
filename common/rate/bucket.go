package rate

import (
	"sync/atomic"
	"time"

	"github.com/juju/ratelimit"
)

type bucketHolder struct {
	b *ratelimit.Bucket
}

// DynamicBucket wraps a *ratelimit.Bucket so active connections pick up speed
// limit changes atomically without being torn down.
type DynamicBucket struct {
	v atomic.Value // bucketHolder
}

func NewDynamicBucket(rateBytesPerSec int64) *DynamicBucket {
	d := &DynamicBucket{}
	d.Update(rateBytesPerSec)
	return d
}

// WrapBucket wraps an existing *ratelimit.Bucket (for tests or callers with
// preconfigured buckets).
func WrapBucket(bucket *ratelimit.Bucket) *DynamicBucket {
	d := &DynamicBucket{}
	d.v.Store(bucketHolder{b: bucket})
	return d
}

func (d *DynamicBucket) Update(rateBytesPerSec int64) {
	if d == nil {
		return
	}
	if rateBytesPerSec <= 0 {
		d.v.Store(bucketHolder{b: nil})
		return
	}
	d.v.Store(bucketHolder{
		b: ratelimit.NewBucketWithQuantum(time.Second, rateBytesPerSec, rateBytesPerSec),
	})
}

func (d *DynamicBucket) Get() *ratelimit.Bucket {
	if d == nil {
		return nil
	}
	if holder, ok := d.v.Load().(bucketHolder); ok {
		return holder.b
	}
	return nil
}

func (d *DynamicBucket) Wait(count int64) {
	if count <= 0 {
		return
	}
	if b := d.Get(); b != nil {
		b.Wait(count)
	}
}

func (d *DynamicBucket) Take(count int64) time.Duration {
	if count <= 0 {
		return 0
	}
	if b := d.Get(); b != nil {
		return b.Take(count)
	}
	return 0
}

func (d *DynamicBucket) Rate() float64 {
	if b := d.Get(); b != nil {
		return b.Rate()
	}
	return 0
}
