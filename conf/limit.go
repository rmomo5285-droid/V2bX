package conf

type LimitConfig struct {
	EnableRealtime          bool                     `json:"EnableRealtime"`
	SpeedLimit              int                      `json:"SpeedLimit"`
	IPLimit                 int                      `json:"DeviceLimit"`
	DeviceLimitGrace        int                      `json:"DeviceLimitGrace"` // 0 -> default +1 grace slot; negative disables grace
	ConnLimit               int                      `json:"ConnLimit"`
	AbuseGuardConfig        *AbuseGuardConfig        `json:"AbuseGuardConfig"`
	EnableIpRecorder        bool                     `json:"EnableIpRecorder"`
	IpRecorderConfig        *IpReportConfig          `json:"IpRecorderConfig"`
	EnableDynamicSpeedLimit bool                     `json:"EnableDynamicSpeedLimit"`
	DynamicSpeedLimitConfig *DynamicSpeedLimitConfig `json:"DynamicSpeedLimitConfig"`
}

type AbuseGuardConfig struct {
	Enable                  bool `json:"Enable"`
	WindowSeconds           int  `json:"WindowSeconds"`
	MaxClientConnections    int  `json:"MaxClientConnections"`
	MaxOutboundConnections  int  `json:"MaxOutboundConnections"`
	MaxDistinctDestinations int  `json:"MaxDistinctDestinations"`
	MaxDistinctIPTargets    int  `json:"MaxDistinctIPTargets"`
	MaxDistinctPorts        int  `json:"MaxDistinctPorts"`
	// UDP-specific target limits override the TCP-compatible values above.
	// MaxUDPDistinctPorts defaults to disabled. A negative value disables the
	// corresponding limit. Zero selects the default or compatibility fallback.
	MaxUDPDistinctDestinations int `json:"MaxUDPDistinctDestinations"`
	MaxUDPDistinctIPTargets    int `json:"MaxUDPDistinctIPTargets"`
	MaxUDPDistinctPorts        int `json:"MaxUDPDistinctPorts"`
	BlockSeconds               int `json:"BlockSeconds"`
	MaxTrackedUsers            int `json:"MaxTrackedUsers"`
	// Abuse Guard v2 (auto-active when Enable is true unless LegacyMode is set).
	ShadowMode               bool     `json:"ShadowMode"`
	LegacyMode               bool     `json:"LegacyMode"`
	ScanWindowSeconds        int      `json:"ScanWindowSeconds"`
	CooldownSeconds          int      `json:"CooldownSeconds"`
	OutboundRatePerMinute    int      `json:"OutboundRatePerMinute"`
	MaxFailedDistinctIPs     int      `json:"MaxFailedDistinctIPs"`
	MaxFailedDistinctSubnets int      `json:"MaxFailedDistinctSubnets"`
	MaxFailedPortsPerHost    int      `json:"MaxFailedPortsPerHost"`
	MaxFailedDestinations    int      `json:"MaxFailedDestinations"`
	ProxyLoopDomains         []string `json:"ProxyLoopDomains"`
	ProxyLoopIPs             []string `json:"ProxyLoopIPs"`
	ProxyLoopListPath        string   `json:"ProxyLoopListPath"`
}

type RecorderConfig struct {
	Url     string `json:"Url"`
	Token   string `json:"Token"`
	Timeout int    `json:"Timeout"`
}

type RedisConfig struct {
	Address  string `json:"Address"`
	Password string `json:"Password"`
	Db       int    `json:"Db"`
	Expiry   int    `json:"Expiry"`
}

type IpReportConfig struct {
	Periodic       int             `json:"Periodic"`
	Type           string          `json:"Type"`
	RecorderConfig *RecorderConfig `json:"RecorderConfig"`
	RedisConfig    *RedisConfig    `json:"RedisConfig"`
	EnableIpSync   bool            `json:"EnableIpSync"`
}

type DynamicSpeedLimitConfig struct {
	Periodic   int   `json:"Periodic"`
	Traffic    int64 `json:"Traffic"`
	SpeedLimit int   `json:"SpeedLimit"`
	ExpireTime int   `json:"ExpireTime"`
}
