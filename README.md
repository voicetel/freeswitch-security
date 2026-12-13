# FreeSWITCH Security

[![CI](https://github.com/voicetel/freeswitch-security/actions/workflows/ci.yml/badge.svg)](https://github.com/voicetel/freeswitch-security/actions/workflows/ci.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/voicetel/freeswitch-security)](https://goreportcard.com/report/github.com/voicetel/freeswitch-security)
[![Go Reference](https://pkg.go.dev/badge/github.com/voicetel/freeswitch-security.svg)](https://pkg.go.dev/github.com/voicetel/freeswitch-security)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A high-performance security application for FreeSWITCH that provides comprehensive protection against VoIP attacks through real-time event monitoring, intelligent rate limiting, and dynamic threat response. Built with Go for maximum performance and scalability.

## 🚀 Features

### Advanced Security Management
- **Intelligent IP Whitelisting/Blacklisting**: Dynamic management with TTL support and automatic cleanup
- **Auto-blocking with ipset**: O(1) kernel hash set behind one iptables DROP rule, with in-kernel ban expiry
- **Failed Registration Tracking**: Multi-layered detection of authentication attacks
- **Wrong Call State Detection**: Identify toll fraud and system abuse attempts
- **Untrusted Network Filtering**: Pattern-based blocking of known malicious domains
- **ESL CVE Guard**: FreeSWITCH CVE exploit signatures seen on ESL events (CVE-2026-116779's SIP MESSAGE `api+` chat-proto RCE, CVE-2026-116786's REFER variable injection, and the related November 2026 batch) instantly ban the sending endpoint — kernel ipset + fleet-wide chanDaemon report — and a connect-time version fingerprint flags vulnerable FreeSWITCH releases
- **Bounded Work Queues**: Generously sized fixed buffers with non-blocking enqueue and drop accounting

### High-Performance Architecture
- **Channel-Based Processing**: Asynchronous event handling with worker pools
- **Memory Pool Management**: Efficient object reuse to minimize garbage collection
- **Sharded Rate Counters**: Per-IP counters across 16 lock shards eliminate contention under multi-source load
- **Batch Operations**: Optimized batch processing for IPTables and cache operations
- **Thread-Safe Operations**: Concurrent access support with fine-grained locking

### Real-Time ESL Integration
- **Multi-Worker Event Processing**: Configurable worker pools for high-throughput event handling
- **Automatic Reconnection**: Exponential backoff with connection resilience
- **Memory-Optimized Event Handling**: Object pooling for zero-allocation event processing
- **Lock-Free Hot Paths**: Atomic statistics and in-place whitelist refresh keep workers from blocking
- **Comprehensive Event Support**: Registration, call creation, and security events
- **Secure Command Interface**: Whitelist-based command execution with audit logging

### Intelligent Rate Limiting
- **Adaptive Call Rate Limiting**: Per-IP call frequency controls with automatic adjustment
- **Registration Flood Protection**: Advanced detection and mitigation of registration attacks
- **Whitelist Bypass**: Trusted IP exemptions from rate limiting
- **Automatic Cleanup**: Memory-efficient expired counter removal
- **Real-time Monitoring**: Live rate tracking with detailed statistics

### Enterprise-Grade Caching
- **In-Memory Response Cache**: lightweight TTL cache for HTTP responses (stdlib, no external dependency)
- **Channel-Based Write Operations**: Batched writes for optimal performance
- **Configurable TTLs**: Granular expiration control for different data types
- **Automatic Eviction**: Intelligent cleanup to prevent memory bloat
- **Statistics and Monitoring**: Comprehensive cache performance metrics

## 📁 Project Structure

```
├── main.go              # Application entry point and graceful shutdown
├── config.go            # Configuration management with environment variable support
├── cache.go             # In-memory TTL response cache (stdlib)
├── security.go          # Core security engine: lists, batching, firewall
├── ipset.go             # Kernel ipset firewall backend (one match-set DROP rule)
├── reporter.go          # chanDaemon ban-reporting client (D39)
├── allowlist.go         # Source-IP allow-list middleware for state-changing endpoints
├── esl.go               # Event Socket Layer integration with worker pools
├── cve.go               # ESL CVE guard: exploit signatures ban endpoints instantly
├── rate.go              # Sharded per-IP rate limiting with automatic cleanup
├── routes.go            # REST API with request processing pipeline
├── errors.go            # Sentinel errors
├── logging.go           # Centralized logging system with configurable levels
├── pprof.go             # Optional loopback-only pprof diagnostics server
├── Makefile             # Build, test, lint, coverage, and benchmark targets
├── *_test.go            # Hermetic test suite (no FreeSWITCH or iptables needed)
├── config.json.example  # Annotated configuration example
├── openapi.yaml         # OpenAPI 3.0 spec for the REST API
├── README.md            # This comprehensive documentation
├── chandaemon.md        # Central ban-repository (chanDaemon) integration guide
├── logging.md           # Detailed logging system documentation
├── iptables.md          # ipset firewall integration and security guide
└── esl.md               # ESL Command API documentation
```

## ⚡ Performance Characteristics

Benchmarked with the in-repo suite (`make bench`, statistically validated
with `benchstat`); figures from a 12th-gen mobile CPU (absolute numbers are
machine-dependent — the architecture below is the point):

- **Event Pipeline**: sub-microsecond per event end-to-end (queue → worker →
  rate + security checks). Each worker drains its **own** queue with the
  reader round-robining across them, so receivers never contend on a single
  channel lock (~40% faster pipeline than the shared-queue design)
- **Allocation-free IP handling**: `net/netip` on every per-event path — the
  trusted-network and rate checks parse and match without heap allocations
  (cut the per-event IP work 27–50%)
- **Rate Checks**: per-IP counters sharded across 16 locks for contention-free
  multi-source traffic
- **Registration Hot Path**: in-place whitelist refresh + atomic statistics
  keep the worker off the lock and off the batch-ticker stall
- **ESL CVE Guard**: signature checks on `MESSAGE`/`CHANNEL_CREATE` are
  allocation-free (~62–145 ns per check; ~83 ns added to the channel-create
  pipeline with the guard on), and the instant ban is synchronous for the
  rare exploit event — never on the per-packet hot path
- **Whitelist Refresh Fast Path**: re-registrations take a read-lock fast
  path; entries are rewritten (and TTL-extended) at most once per 5 minutes
  per IP, so the security mutex is never held in write mode on the
  per-event path
- **Memory Efficiency**: pooled event objects, ~3 allocs/event in steady state
- **Firewall**: kernel ipset (O(1) membership, in-kernel ban expiry) behind a
  single iptables rule
- **Worker Pool**: sized from CPU count (2–8 workers)

## 🛠 Installation

### Prerequisites

- **Go 1.18+** - Modern Go version with generics support
- **FreeSWITCH** with Event Socket Layer (ESL) enabled
- **IPTables + ipset** - For automatic IP blocking (Linux systems; `apt install ipset` or `dnf install ipset`)
- **Root/Sudo Access** - Required for IPTables rule management

### Quick Start

1. **Clone and Build**:
   ```bash
   git clone https://github.com/voicetel/freeswitch-security.git
   cd freeswitch-security
   make build    # static, stripped binary in bin/
   ```

2. **Configure Application**:
   ```bash
   # The application creates a default config.json on first run
   ./bin/freeswitch-security
   # Edit config.json with your settings, then restart
   ```

3. **Set Permissions** (for IPTables integration):
   ```bash
   # Option 1: Run as root
   sudo ./bin/freeswitch-security

   # Option 2: Grant CAP_NET_ADMIN capability
   sudo setcap cap_net_admin=+ep ./bin/freeswitch-security
   ./bin/freeswitch-security
   ```

## ⚙️ Configuration

### Complete Configuration Example

```json
{
  "server": {
    "host": "127.0.0.1",
    "port": "8088",
    "log_requests": true,
    "log_responses": false,
    "pprof_enabled": false,
    "pprof_addr": "127.0.0.1:6060"
  },
  "freeswitch": {
    "default_domain": "your-domain.com"
  },
  "cache": {
    "enabled": true,
    "security_ttl": "5m",
    "cleanup_interval": "5m"
  },
  "security": {
    "enabled": true,
    "esl_host": "127.0.0.1",
    "esl_port": "8021",
    "esl_password": "ClueCon",
    "esl_allowed_commands": [
      "status",
      "uptime",
      "version",
      "show channels",
      "show registrations"
    ],
    "max_failed_attempts": 5,
    "failed_attempts_window": "10m",
    "auto_block_enabled": true,
    "block_duration": "1h",
    "whitelist_enabled": true,
    "whitelist_ttl": "24h",
    "trusted_networks": [
      "127.0.0.1/8",
      "10.0.0.0/8",
      "172.16.0.0/12",
      "192.168.0.0/16"
    ],
    "untrusted_networks": [
      "suspicious-provider.com",
      "known-bad-domain.net"
    ],
    "iptables_chain": "FREESWITCH",
    "auto_whitelist_on_success": true,
    "esl_log_level": "info",
    "reconnect_backoff": "5s",
    "max_wrong_call_states": 5,
    "wrong_call_state_window": "10m",
    "mod_sms": {
      "protection_enabled": true
    },
    "cve": {
      "protection_enabled": true,
      "block_duration": "24h"
    },
    "rate_limit": {
      "enabled": true,
      "call_rate_limit": 20,
      "call_rate_interval": "1m",
      "registration_limit": 10,
      "registration_window": "1m",
      "auto_block_on_exceed": true,
      "block_duration": "15m",
      "whitelist_bypass": true,
      "cleanup_interval": "5m"
    }
  }
}
```

### Environment Variables

Override any configuration value using environment variables:

| Variable | Description | Example |
|----------|-------------|---------|
| `SERVER_HOST` | Server bind address | `0.0.0.0` |
| `SERVER_PORT` | Server port | `8088` |
| `SECURITY_ESL_HOST` | FreeSWITCH ESL host | `192.168.1.100` |
| `SECURITY_ESL_PASSWORD` | ESL password | `mySecurePassword` |
| `SECURITY_ESL_ALLOWED_COMMANDS` | Allowed ESL commands (JSON array) | `["status","uptime"]` |
| `SECURITY_MAX_FAILED_ATTEMPTS` | Failed attempts threshold | `10` |
| `SECURITY_AUTO_BLOCK` | Enable auto-blocking | `true` |
| `SECURITY_TRUSTED_NETWORKS` | Trusted networks (JSON array) | `["10.0.0.0/8"]` |
| `SECURITY_MOD_SMS_PROTECTION` | Unload the vulnerable `mod_sms` module and re-apply on reload | `true` |
| `SECURITY_CVE_PROTECTION` | Ban endpoints whose ESL events carry known CVE exploit signatures | `true` |
| `SECURITY_CVE_BLOCK_DURATION` | Ban length for CVE guard blocks | `24h` |
| `SECURITY_IPTABLES_CHAIN` | Chain holding the ipset match-set DROP rule | `INPUT` |
| `SECURITY_IPSET_NAME` | Name of the managed ipset | `freeswitch-security` |
| `SECURITY_DRY_RUN` | Log firewall actions without executing them | `true` |
| `SECURITY_CHANDAEMON_ENABLED` | Report bans to the central chanDaemon repository | `true` |
| `SECURITY_CHANDAEMON_REPORT_URL` | chanDaemon report endpoint (empty disables reporting) | `https://ipban.support.voicetel.com/api/v1/ip-bans/report` |
| `SECURITY_CHANDAEMON_BLOCKER_URL` | This node's own base URL chanDaemon pushes unbans to | `http://198.51.100.10:8088` |
| `SECURITY_CHANDAEMON_SERVICE_NAME` | Sending-daemon identity in reports | `freeswitch-security` |
| `SECURITY_CHANDAEMON_REPORT_TIMEOUT` | Per-report POST timeout | `5s` |
| `SECURITY_CHANDAEMON_ALLOWED_API_IPS` | Source IPs/CIDRs allowed to drive state-changing endpoints (JSON array; empty = unrestricted) | `["127.0.0.1","::1"]` |
| `SERVER_PPROF_ENABLED` | Enable pprof diagnostics server | `true` |
| `SERVER_PPROF_ADDR` | pprof bind address (keep loopback) | `127.0.0.1:6060` |

## 📈 Profiling & Performance

Setting `server.pprof_enabled` exposes Go's `net/http/pprof` diagnostics on a
**dedicated, loopback-only** listener (`server.pprof_addr`, default
`127.0.0.1:6060`) — never on the public API port:

```bash
go tool pprof http://127.0.0.1:6060/debug/pprof/profile?seconds=30
```

The benchmark suite includes `BenchmarkEventPipeline_RealisticMix`, a
production-shaped end-to-end pipeline benchmark (~350 ns/event at 4 workers),
`BenchmarkEventPipeline_ProductionDefaults`, the same mix with the production
security defaults enabled — auto-whitelist-on-success and the ESL CVE guard —
which is the steady-state profiling target, and
`BenchmarkRegistrationAutoWhitelist`, a canary guarding the registration
hot path (~230 ns; it regresses to ~100 ms if a blocking whitelist call is
ever reintroduced). Validate changes with `benchstat` over `-count=10` runs.

## 🧪 Development & Testing

```bash
make build      # static, stripped binary in bin/
make test       # race-enabled test suite
make coverage   # coverage report (currently ~98% of statements)
make quality    # format check + vet + lint + race tests with coverage
make bench      # benchmark suite (-count=10, benchstat-ready)
make lint       # golangci-lint with the repo configuration
```

The test suite is fully **hermetic**: an in-process FreeSWITCH ESL server
and a faked iptables layer mean tests never touch a real FreeSWITCH, never
modify host firewall state, and need no special privileges. CI runs the
same chain on every push and pull request.

## 🔧 FreeSWITCH Configuration

### Enable Event Socket Module

```xml
<!-- In modules.conf.xml -->
<load module="mod_event_socket"/>
```

### Configure Event Socket

```xml
<!-- In event_socket.conf.xml -->
<configuration name="event_socket.conf" description="Socket Client">
  <settings>
    <param name="nat-map" value="false"/>
    <param name="listen-ip" value="127.0.0.1"/>
    <param name="listen-port" value="8021"/>
    <param name="password" value="ClueCon"/>
    <param name="apply-inbound-acl" value="lan"/>
  </settings>
</configuration>
```

## 🌐 REST API Reference

### System Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| `GET` | `/health` | Health check |
| `GET` | `/system/stats` | System resource usage |
| `GET` | `/security/status` | Security system overview |
| `GET` | `/security/stats` | Detailed security statistics (includes `reportsSent`/`reportsFailed`) |
| `DELETE` | `/api/v1/ips/{ip}/block` | Lift a ban — the chanDaemon unban fan-out receiver (gated by the API allow-list) |

State-changing endpoints (`POST`/`PUT`/`PATCH`/`DELETE`) are restricted to the
source IPs in `security.chandaemon.allowed_api_ips`; read-only `GET`s are always
open. See [chandaemon.md](chandaemon.md) for the central ban-repository
integration (ban reporting and the unban fan-out).

### Security Management

#### Whitelist Operations
```bash
# List whitelisted IPs
GET /security/whitelist

# Add IP to whitelist
POST /security/whitelist
{
  "ip": "192.168.1.100",
  "userId": "1001",
  "domain": "example.com",
  "permanent": false
}

# Batch whitelist operations
POST /security/whitelist/batch
[
  {"ip": "192.168.1.100", "userId": "1001"},
  {"ip": "192.168.1.101", "userId": "1002"}
]

# Remove from whitelist
DELETE /security/whitelist/192.168.1.100

# Check whitelist status
GET /security/whitelist/192.168.1.100
```

#### Blacklist Operations
```bash
# List blacklisted IPs
GET /security/blacklist

# Add IP to blacklist
POST /security/blacklist
{
  "ip": "203.0.113.100",
  "reason": "Excessive failed registrations",
  "permanent": false
}

# Batch blacklist operations
POST /security/blacklist/batch
[
  {"ip": "203.0.113.100", "reason": "Brute force"},
  {"ip": "203.0.113.101", "reason": "Toll fraud"}
]

# Remove from blacklist
DELETE /security/blacklist/203.0.113.100
```

### ESL Management

```bash
# Get ESL connection status
GET /security/esl

# Send command to FreeSWITCH
POST /security/esl/command
{
  "command": "status"
}

# Change log level
POST /security/esl/log-level
{
  "level": "debug"
}

# Force reconnection
POST /security/esl/reconnect
```

### Rate Limiting

```bash
# Get rate limiting configuration
GET /security/rate-limit

# View current call rates
GET /security/rate-limit/calls

# View registration rates
GET /security/rate-limit/registrations
```

### Monitoring and Analytics

```bash
# View failed registration attempts
GET /security/failed

# View wrong call state events
GET /security/wrong-call-states

# View IPTables rules
GET /security/iptables

# Cache statistics
GET /cache/stats

# Clear security cache
POST /cache/security/clear
```

## 🛡️ Security Best Practices

### IPTables Integration

The application uses **DROP** instead of **REJECT** for superior security:

- **Stealth Mode**: Silently discards malicious packets
- **Resource Efficiency**: No CPU waste on ICMP responses
- **Reconnaissance Protection**: Attackers can't fingerprint your firewall
- **Timeout-Based Blocking**: Connections timeout rather than fail immediately

### Network Security

1. **Trusted Networks**: Configure RFC 1918 networks appropriately
2. **Reverse Proxy**: Use nginx/HAProxy with TLS for API access
3. **Firewall Rules**: Restrict API access to management networks
4. **Regular Updates**: Keep the application and dependencies updated

### Operational Security

1. **Log Monitoring**: Implement log analysis and alerting
2. **Backup Configuration**: Regular config and whitelist backups
3. **Access Control**: Use strong authentication for API access
4. **Capacity Planning**: Monitor queue sizes and performance metrics

### ESL CVE Guard

FreeSWITCH advisories (the November 2026 batch) publish exploit markers that
are visible on the event socket, and this daemon already inspects every ESL
event on its worker path. When an event matches a known CVE exploit
signature, the **sending endpoint is banned instantly** — the blacklist entry
and the kernel ipset add are applied synchronously (no batch ticker) so the
next packet of the attack dies in the kernel, and the ban is reported to
chanDaemon for fleet-wide visibility and unban fan-out.

| CVE | Signature | Action |
|-----|-----------|--------|
| **CVE-2026-116779** (9.8, CISA KEV, exploited) | `MESSAGE` event whose To user selects the `api` chat proto (`api+…`, case-insensitive) — routes the rest of the To user into `switch_api_execute()` | Ban the source IP (`from_sip_ip`, with fallbacks for other chat transports) immediately |
| **CVE-2026-116786** (8.8) | `CHANNEL_CREATE` with an injected `execute_on_originate=system` / `api_hangup_hook=system` (raw `sip_invite_params` block or applied variable) | Ban the leg's network IP and `uuid_kill` the channel |
| **CVE-2026-116573** (7.5) / **CVE-2026-116572** (6.5) | `CHANNEL_CREATE` whose SIP To-user or Contact value exceeds 480 bytes — the 512-byte stack buffers on the dialog-event path these fields overflow into are never legitimately approached | Ban the INVITE source and `uuid_kill` the channel (this also kills the follow-up SUBSCRIBE the overflow requires) |

The MESSAGE signature also covers the **verto** variant (1.11.3 gated `enable-chat-api-proto` in mod_verto too) and, once 1.11.4's `enable-info-api-request` ships in your FreeSWITCH, the **SIP INFO** variant of the same API-command class: the ban applies to any chat-transport MESSAGE event carrying the `api+` selector, whatever header the source IP arrives in.

On every (re)connect the daemon also fingerprints the FreeSWITCH release via
the `version` API and reports it — plus the tracked CVEs the release is still
vulnerable to — in `GET /security/esl` (`freeswitchVersion`,
`freeswitchVulnerableTo`, `cveProtectionEnabled`). The tracked set now spans
the October/November 2026 batches (CVE-2026-115928, -116567…-116574,
-116780…-116790, -119292), the June 2026 verto/cJSON batch
(CVE-2026-49840/-49841/-49842/-49843/-49847/-49848), and the earlier
PUBLISH/XML/STUN fixes (CVE-2026-45771, -49472, -49475). Advisories whose
remediation needs configuration *on top of* the patched version are surfaced
separately as `freeswitchCVENeedsConfig` — currently **CVE-2026-119293**
(RTP Bleed/Inject, CVSS 4.0 9.3: set
`rtp_auto_adjustment_wait_for_advertised_ms` and
`rtp_packet_not_advertised_reject_threshold`; both default to 0 even on
1.11.4). Bans are counted in `GET /security/stats` as `cveBlocks`.

This is a compensating control, not the fix: an ESL event fires after the
offending request already reached FreeSWITCH, so it cannot undo the first
packet of a chain. It exists to ban the endpoint before the follow-up
messages land, propagate the ban fleet-wide, and make attempts visible.
**Upgrade FreeSWITCH to >= 1.11.4** (the current release: it closes
CVE-2026-116779, the October batch, the RTP pair, and adds the
`enable-info-api-request` gate for SIP INFO) and keep
`enable-chat-api-proto` off on every Sofia profile; see
[esl.md](esl.md) for the full security model.

## 📊 Performance Monitoring

### Key Metrics to Monitor

1. **Event Processing Rate**: Events/second throughput
2. **Queue Depths**: Channel utilization and backlog
3. **Memory Usage**: Pool efficiency and GC pressure
4. **Cache Hit Rates**: Lookup performance and efficiency
5. **Response Times**: API endpoint latency
6. **Error Rates**: Failed operations and connectivity issues

### Performance Tuning

```bash
# Check system performance
GET /system/stats

# Cache performance metrics
GET /cache/stats

# ESL connection health
GET /security/esl
```

## 🔍 Troubleshooting

### Common Issues

#### ESL Connection Problems
```bash
# Check connection status
curl http://localhost:8088/security/esl

# Force reconnection
curl -X POST http://localhost:8088/security/esl/reconnect

# Increase log verbosity
curl -X POST http://localhost:8088/security/esl/log-level \
  -H "Content-Type: application/json" \
  -d '{"level":"debug"}'
```

#### High Memory Usage
- Monitor channel statistics for queue buildup
- Check cache hit rates and cleanup intervals
- Verify object pool efficiency in logs

#### Performance Degradation
- Scale worker count based on CPU cores
- Adjust channel buffer sizes
- Optimize cache configuration

### Debug Commands

```bash
# Enable debug logging
export SECURITY_ESL_LOG_LEVEL=debug

# Monitor resource usage
watch -n 1 'curl -s http://localhost:8088/system/stats | jq'
```

## 🚀 Advanced Features

### Bounded Queue Design

Internal queues use generously sized fixed buffers with non-blocking
enqueue. Overflow drops are counted and reported through the stats
endpoints rather than blocking event readers — predictable behavior under
attack-level load, with no resize races.

### Memory Pool Optimization

Event processing uses object pools for low-allocation performance:

- **Pre-allocated Objects**: Reusable event structures via `sync.Pool`
- **Steady State**: 3 allocations per event through the full pipeline
- **Predictable Memory**: fixed-capacity queues bound worst-case usage

### Batch Processing

Optimized batch operations for maximum efficiency:

- **IPTables Commands**: Grouped rule modifications
- **Cache Operations**: Batched writes and deletes
- **Database Updates**: Consolidated security event processing
- **Network Efficiency**: Reduced system call overhead

## 🙌 Contributors

We welcome contributions! Thanks to these awesome people:

- [Michael Mavroudis](https://github.com/mavroudis) - Lead Developer & Architect

## 💖 Sponsors

Proudly supported by:

| Sponsor | Contribution |
|---------|--------------|
| [VoiceTel Communications](http://www.voicetel.com) | Primary development and testing infrastructure |

## 📄 License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.

---

## 🔗 Additional Documentation

- [Detailed Logging Guide](logging.md) - Comprehensive logging configuration and troubleshooting
- [IPTables Security Guide](iptables.md) - Advanced firewall integration and best practices
- [ESL Command API](esl.md) - FreeSWITCH command interface documentation

For support, please visit our [GitHub Issues](https://github.com/voicetel/freeswitch-security/issues) page.
