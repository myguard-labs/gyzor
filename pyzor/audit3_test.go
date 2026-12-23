package pyzor

import (
	"context"
	"sync"
	"testing"
	"time"
)

func TestResolveCachesAndInvalidates(t *testing.T) {
	c := &Client{}
	s := Server{Host: "127.0.0.1", Port: 24441}
	a1, err := c.resolve(context.Background(), s)
	if err != nil {
		t.Fatal(err)
	}
	a2, _ := c.resolve(context.Background(), s)
	if a1 != a2 {
		t.Error("expected cached address reuse (same pointer)")
	}
	c.invalidateAddr(s)
	c.addrMu.Lock()
	_, ok := c.addrCache[s.addr()]
	c.addrMu.Unlock()
	if ok {
		t.Error("expected entry evicted after invalidateAddr")
	}
}

// TestFanoutBoundedManyServers holds every answer until maxFanout requests are in:
// that many must be sent at once, and not one more.
func TestFanoutBoundedManyServers(t *testing.T) {
	const n = maxFanout*2 + 3
	var mu sync.Mutex
	var once sync.Once
	waiting, most := 0, 0
	release := make(chan struct{})
	answer := okResp(5, 0)
	servers := make([]Server, 0, n)
	for i := 0; i < n; i++ {
		servers = append(servers, startFake(t, func(req []byte) []byte {
			mu.Lock()
			waiting++
			if waiting > most {
				most = waiting
			}
			if waiting == maxFanout {
				once.Do(func() { close(release) })
			}
			mu.Unlock()
			<-release
			time.Sleep(20 * time.Millisecond) // time for one more to come in
			mu.Lock()
			if waiting > most {
				most = waiting
			}
			waiting--
			mu.Unlock()
			return answer(req)
		}).addr)
	}
	res := New(Config{Servers: servers, Timeout: 10 * time.Second}).CheckDigest("digest")
	if len(res.Servers) != n || !res.AllOK() || res.Count != 5 {
		t.Errorf("%d results, all ok %v, count %d", len(res.Servers), res.AllOK(), res.Count)
	}
	if most != maxFanout {
		t.Errorf("%d requests at once, want %d", most, maxFanout)
	}
}
