package accesslog

import (
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// Config is optional. Ingest endpoints accept JSONEachRow directly; the
// clickhouse_http backend constructs an INSERT for a configurable database/table.
type Config struct {
	Enabled        bool
	Backend        string
	Endpoint       string
	Database       string
	Table          string
	Username       string
	Password       string `json:",omitzero"`
	PasswordFile   string `json:",omitzero"`
	QueueCapacity  int
	QueueMaxBytes  int
	BatchSize      int
	BatchMaxBytes  int
	FlushInterval  string
	RequestTimeout string
	// Telemetry is automatically enabled whenever AccessLog is enabled (unless
	// TelemetryDisabled is true) and writes to a separate table or sibling endpoint.
	TelemetryEnabled  bool
	TelemetryDisabled bool
	TelemetryTable    string
	TelemetryEndpoint string
	EntryTag          string
	KeepProbeLogs     bool     // default false: drop small allow 80/443 <=30s probe logs
	ProbeMaxBytes     uint64   // default 65536 (64 KiB)
	ProbeDomains      []string // optional override of built-in probe domain list
	ExtraProbeDomains []string // optional domains appended to probe domain list
	IncludeStartedAt  bool     // default false: omit started_at (ClickHouse stores NULL)
}

// ForTelemetry preserves the existing transport and credentials, deriving a
// sibling endpoint (e.g. /ingest -> /ingest-telemetry) or separate table
// (node_telemetry) by default so nodes need no manual config edits.
func (c Config) ForTelemetry() (Config, error) {
	next := c
	next.Enabled = (c.Enabled || c.TelemetryEnabled) && !c.TelemetryDisabled
	next.TelemetryEnabled = false
	next.TelemetryDisabled = false
	if !next.Enabled {
		return next, nil
	}
	if c.Backend == "clickhouse_http" {
		next.Table = c.TelemetryTable
		if next.Table == "" {
			next.Table = "node_telemetry"
		}
		if next.Table == c.Table || next.Table == "access_log" {
			return Config{}, fmt.Errorf("telemetry requires a separate table")
		}
	} else {
		endpoint := strings.TrimSpace(c.TelemetryEndpoint)
		if endpoint == "" {
			u, err := url.Parse(c.Endpoint)
			if err != nil || u.Host == "" {
				return Config{}, fmt.Errorf("invalid access log endpoint for telemetry")
			}
			p := strings.TrimRight(u.Path, "/")
			if p == "" {
				u.Path = "/ingest-telemetry"
			} else {
				u.Path = p + "-telemetry"
			}
			u.RawQuery = ""
			u.Fragment = ""
			endpoint = u.String()
		}
		if endpoint == c.Endpoint {
			return Config{}, fmt.Errorf("ingest telemetry requires a separate TelemetryEndpoint")
		}
		next.Endpoint = endpoint
	}
	// The telemetry worker has its own small, bounded queue and one connection.
	next.QueueCapacity = 2048
	next.QueueMaxBytes = 2 << 20
	next.BatchSize = 128
	next.BatchMaxBytes = 128 << 10
	return next.Prepare()
}

var identifier = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func (c Config) Prepare() (Config, error) {
	if !c.Enabled {
		return c, nil
	}
	if c.Backend == "" {
		c.Backend = "ingest"
	}
	if c.Backend != "ingest" && c.Backend != "clickhouse_http" {
		return c, fmt.Errorf("unsupported access log backend")
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Host == "" || u.User != nil || u.Fragment != "" {
		return c, fmt.Errorf("invalid access log endpoint (no URL credentials or fragment allowed)")
	}
	ip := net.ParseIP(u.Hostname())
	if u.Scheme != "https" && !(u.Scheme == "http" && (u.Hostname() == "localhost" || ip != nil && ip.IsLoopback())) {
		return c, fmt.Errorf("access log endpoint requires HTTPS (HTTP allowed only on loopback)")
	}
	if c.Backend == "clickhouse_http" {
		if c.Database == "" {
			c.Database = "default"
		}
		if c.Table == "" {
			c.Table = "access_log"
		}
		if !identifier.MatchString(c.Database) || !identifier.MatchString(c.Table) {
			return c, fmt.Errorf("invalid access log database/table identifier")
		}
		q := u.Query()
		q.Set("query", "INSERT INTO "+c.Database+"."+c.Table+" FORMAT JSONEachRow")
		q.Set("async_insert", "1")
		q.Set("wait_for_async_insert", "1")
		q.Set("wait_end_of_query", "1")
		q.Set("input_format_skip_unknown_fields", "1")
		u.RawQuery = q.Encode()
	} else if u.RawQuery != "" {
		return c, fmt.Errorf("ingest endpoint must not contain a query string")
	}
	c.Endpoint = u.String()
	if c.Username == "" || len(c.Username) > 128 || strings.ContainsAny(c.Username, "\r\n") {
		return c, fmt.Errorf("invalid access log username")
	}
	if c.PasswordFile != "" {
		if c.Password != "" {
			return c, fmt.Errorf("use either Password or PasswordFile")
		}
		f, err := os.Open(c.PasswordFile)
		if err != nil {
			return c, fmt.Errorf("open access log password file: %w", err)
		}
		defer f.Close()
		b, err := io.ReadAll(io.LimitReader(f, 4097))
		if err != nil || len(b) > 4096 {
			return c, fmt.Errorf("invalid access log password file")
		}
		c.Password = strings.TrimRight(string(b), "\r\n")
	}
	if c.Password == "" || len(c.Password) > 4096 || strings.ContainsAny(c.Password, "\r\n") {
		return c, fmt.Errorf("invalid access log password")
	}
	if c.QueueCapacity == 0 {
		c.QueueCapacity = 4096
	}
	if c.QueueMaxBytes == 0 {
		c.QueueMaxBytes = 4 << 20
	}
	if c.BatchSize == 0 {
		c.BatchSize = 512
	}
	if c.BatchMaxBytes == 0 {
		c.BatchMaxBytes = 512 << 10
	}
	if c.QueueCapacity < 1 || c.QueueCapacity > 32768 || c.QueueMaxBytes < 4096 || c.QueueMaxBytes > 32<<20 || c.BatchSize < 1 || c.BatchSize > 2048 || c.BatchMaxBytes < 4096 || c.BatchMaxBytes > 2<<20 {
		return c, fmt.Errorf("access log queue/batch limits out of range")
	}
	if c.FlushInterval == "" {
		c.FlushInterval = "15s"
	}
	if c.ProbeMaxBytes == 0 {
		c.ProbeMaxBytes = 65536
	}
	if c.RequestTimeout == "" {
		c.RequestTimeout = "10s"
	}
	for name, value := range map[string]string{"FlushInterval": c.FlushInterval, "RequestTimeout": c.RequestTimeout} {
		d, err := time.ParseDuration(value)
		maxDuration := time.Minute
		if name == "FlushInterval" {
			maxDuration = 2 * time.Minute
		}
		if err != nil || d < 100*time.Millisecond || d > maxDuration {
			return c, fmt.Errorf("invalid access log %s", name)
		}
	}
	return c, nil
}
