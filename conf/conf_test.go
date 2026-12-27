package conf

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestConf_LoadFromPath(t *testing.T) {
	c := New()
	if err := c.LoadFromPath("../example/config.json"); err != nil {
		t.Fatalf("load example config: %v", err)
	}
}

func TestConf_Watch(t *testing.T) {
	data, err := os.ReadFile("../example/config.json")
	if err != nil {
		t.Fatalf("read example config: %v", err)
	}
	path := filepath.Join(t.TempDir(), "config.json")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatalf("write initial config: %v", err)
	}

	c := New()
	reloaded := make(chan struct{})
	var once sync.Once
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := c.WatchContext(ctx, path, "", "", func(_ *Conf) {
		once.Do(func() { close(reloaded) })
	}); err != nil {
		t.Fatalf("watch config: %v", err)
	}
	if err := os.WriteFile(path, append(data, '\n'), 0o600); err != nil {
		t.Fatalf("update config: %v", err)
	}

	select {
	case <-reloaded:
	case <-time.After(8 * time.Second):
		t.Fatal("timed out waiting for config reload")
	}
}

func TestXrayConfigDefaultLog(t *testing.T) {
	cfg := NewXrayConfig()
	if cfg.LogConfig.Level != "error" || cfg.LogConfig.AccessPath != "none" || cfg.LogConfig.ErrorPath != "none" {
		t.Fatalf("unexpected default xray log config: %+v", cfg.LogConfig)
	}

	cases := []struct {
		name string
		raw  string
		want string
	}{
		{
			name: "missing log section",
			raw:  `{"Cores":[{"Type":"xray"}]}`,
			want: "error",
		},
		{
			name: "only log level set",
			raw:  `{"Cores":[{"Type":"xray","Log":{"Level":"warning"}}]}`,
			want: "warning",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, []byte(tc.raw), 0o600); err != nil {
				t.Fatalf("write temp config: %v", err)
			}
			c := New()
			if err := c.LoadFromPath(path); err != nil {
				t.Fatalf("load config: %v", err)
			}
			if len(c.CoresConfig) != 1 || c.CoresConfig[0].XrayConfig == nil {
				t.Fatalf("expected 1 xray core config, got %+v", c.CoresConfig)
			}
			logCfg := c.CoresConfig[0].XrayConfig.LogConfig
			if logCfg.Level != tc.want {
				t.Fatalf("expected Level=%q, got %q", tc.want, logCfg.Level)
			}
			if logCfg.AccessPath != "none" || logCfg.ErrorPath != "none" {
				t.Fatalf("expected AccessPath/ErrorPath=none, got %+v", logCfg)
			}
		})
	}
}
