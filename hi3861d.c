/*
 * hi3861d.c  --  Netlink Keepalive & Control Daemon for ANRAN C2 (Ingenic T31 + Hi3861L)
 *
 * Implements the userspace control protocol over netlink (protocol 28) to satisfy
 * the Hi3861L's ~180-second boot/inactivity deadline and provide link state monitoring.
 *
 * Requirements (from FINDINGS.md Section 3):
 *   1. Send startup commands: hello (0xa5), get MAC, get IP.
 *   2. Run continuous 1 Hz heartbeat (type 4).
 *   3. Run continuous ~3 s status poll routine (cmd 0x020a).
 *   4. Acknowledge device-originated events (type 1, e.g. link event 0x0af5).
 *   5. Dynamic Wi-Fi credential updates without daemon restart:
 *      - UNIX domain control socket (/tmp/hi3861d.sock) via 'hi3861ctl'
 *      - SIGHUP signal reload from configuration file
 *   6. Track network state and export to /tmp/hi3861_status for system scripts.
 *   7. Daemonize cleanly or run in foreground with signal handling.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <unistd.h>
#include <errno.h>
#include <poll.h>
#include <signal.h>
#include <time.h>
#include <syslog.h>
#include <stdarg.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/sysinfo.h>
#include <sys/un.h>
#include <getopt.h>
#include <linux/netlink.h>

/* Netlink protocol and framing constants */
#define NL_PROTO            28
#define STOCK_NL_PID        1100u
#define MAGIC               0x55u

#define MT_HELLO            0
#define MT_CMD_REQ          1
#define MT_CMD_ACK          2
#define MT_GET_MAC          3
#define MT_HEARTBEAT        4
#define MT_GET_IP           5
#define MT_CMD_REQ_ALT      6
#define MT_CMD_ACK_ALT      7

#define CMD_STATUS          0x020a
#define CMD_LINK_EVENT      0x0af5
#define CMD_SET_WIFI        0x0815
#define CMD_SET_ID          0x2f20

/* Commands with data: the inner checksum depends on the data, so these are
 * plain command bytes and the checksum is computed when the message is built
 * (cmd_with_checksum). ppsapp FUN_004444ec (softAP) and FUN_00444404
 * (disconnect). The softAP is open (stock has no password field); the
 * disconnect also stops a running softAP. */
#define CMDB_SOFTAP         0x07
#define CMDB_DISCONNECT     0x09
#define SOFTAP_SSID_LEN     32

/* Scan (ppsapp wifi ops +0x20, FUN at 0x444d30): 0x3e starts a scan and
 * waits for the reply. 0x3f (ops +0x24, 0x444e18) reads one result: data
 * u8 index padded to 4 bytes, reply data a 48-byte record (layout from the
 * reader at 0x430854 and its log format "wifi[%d] ssid:%s auth:%d
 * channel:%d rssi:%d mac:..."). ppsapp reads indexes until a read fails. */
#define CMDB_SCAN           0x3e
#define CMDB_SCAN_RESULT    0x3f
#define SCAN_RECORD_LEN     48
#define SCAN_REC_SSID       0x00    /* up to 32 bytes, NUL-terminated */
#define SCAN_REC_BSSID      0x21    /* 6 bytes */
#define SCAN_REC_CHANNEL    0x27    /* u8 */
#define SCAN_REC_AUTH       0x28    /* u32 */
#define SCAN_REC_RSSI       0x2c    /* i32, dBm */
#define SCAN_MAX_RESULTS    32

#define HELLO_ID            0xa5
#define CMD_ID_START        0xa6

#define OUTER_HDR_LEN       8
#define INNER_HDR_LEN       8
#define DATA_OFF            (OUTER_HDR_LEN + INNER_HDR_LEN)   /* 16 */

#define SSID_FIELD_LEN      128
#define KEY_FIELD_LEN       128
#define ID_FIELD_LEN        32
#define MAX_PAYLOAD         512

#define DEFAULT_PID_FILE    "/var/run/hi3861d.pid"
#define FALLBACK_PID_FILE   "/tmp/hi3861d.pid"
#define DEFAULT_SOCK_FILE   "/var/run/hi3861d.sock"
#define FALLBACK_SOCK_FILE  "/tmp/hi3861d.sock"
#define DEFAULT_STATUS_FILE "/tmp/hi3861_status"

/* Link states from 0x020a poll and 0x0af5 link event */
#define LINK_STATE_UNKNOWN      0
#define LINK_STATE_CONNECTING   1
#define LINK_STATE_CONNECTED    2
#define LINK_STATE_DISCONNECTED 3

/* Daemon configuration */
struct config {
    bool foreground;
    bool daemonize;
    int verbose;
    uint32_t nl_pid;
    uint32_t hb_interval_ms;
    uint32_t poll_interval_ms;
    int wait_module_sec;
    bool send_preamble;
    char ssid[SSID_FIELD_LEN];
    char key[KEY_FIELD_LEN];
    char dev_id[ID_FIELD_LEN];
    char config_file[256];
    bool has_credentials;
    bool has_id;
    char pid_file[256];
    char sock_file[256];
    char status_file[256];
};

/* Daemon runtime state */
struct daemon_state {
    uint8_t mac[6];
    bool has_mac;

    uint8_t ip[4];
    uint8_t gw[4];
    uint8_t mask[4];
    uint8_t dns[4];
    uint8_t dns2[4];
    bool has_ip;

    uint8_t link_state;
    int32_t rssi;
    bool has_link_state;

    uint32_t hb_sent;
    uint32_t hb_recv;
    uint32_t poll_sent;
    uint32_t poll_recv;
    uint32_t events_recv;
    uint32_t events_acked;

    uint64_t start_ms;
    uint64_t last_rx_ms;

    bool ap_mode;          /* softAP requested and not stopped since */
};

/* Globals */
static volatile sig_atomic_t g_running = 1;
static volatile sig_atomic_t g_reload_requested = 0;
static int g_nl_fd = -1;
static int g_ctl_fd = -1;
static uint32_t g_local_pid = STOCK_NL_PID;
static uint8_t g_req_id = CMD_ID_START;
static struct config g_cfg;
static struct daemon_state g_state;
static const char *g_actual_pid_file = NULL;
static const char *g_actual_sock_file = NULL;

/* One pending request whose reply (type 2 or 7, same command byte) the
 * control handler waits for; see request_reply(). */
static struct {
    uint8_t want;          /* command byte, 0 = none */
    bool got;
    uint16_t dlen;
    uint8_t data[128];
} g_reply;

/* Safe string copy guaranteeing NUL termination and no truncation warnings */
static void safe_strcpy(char *dst, const char *src, size_t dst_size)
{
    if (!dst || dst_size == 0) return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t len = strlen(src);
    if (len >= dst_size) len = dst_size - 1;
    memcpy(dst, src, len);
    dst[len] = '\0';
}

/* Forward declarations */
static int send_credentials(const char *ssid, const char *key);
static int drain_messages(int timeout_ms);
static void write_status_file(void);
static int load_config_file(const char *path, char *out_ssid, char *out_key);

/* Logging helper */
static void log_msg(int priority, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);

    if (g_cfg.foreground) {
        time_t now = time(NULL);
        struct tm tm_buf;
        char tstr[32];
        localtime_r(&now, &tm_buf);
        strftime(tstr, sizeof(tstr), "%Y-%m-%d %H:%M:%S", &tm_buf);

        const char *pstr = "INFO";
        if (priority == LOG_ERR) pstr = "ERROR";
        else if (priority == LOG_WARNING) pstr = "WARN";
        else if (priority == LOG_DEBUG) pstr = "DEBUG";

        FILE *out = (priority == LOG_ERR) ? stderr : stdout;
        fprintf(out, "[%s] [%s] ", tstr, pstr);
        vfprintf(out, fmt, ap);
        fputc('\n', out);
        fflush(out);
    } else {
        vsyslog(priority, fmt, ap);
    }

    va_end(ap);
}

static void log_debug(const char *fmt, ...)
{
    if (g_cfg.verbose < 1) return;
    va_list ap;
    va_start(ap, fmt);
    if (g_cfg.foreground) {
        time_t now = time(NULL);
        struct tm tm_buf;
        char tstr[32];
        localtime_r(&now, &tm_buf);
        strftime(tstr, sizeof(tstr), "%Y-%m-%d %H:%M:%S", &tm_buf);
        printf("[%s] [DEBUG] ", tstr);
        vprintf(fmt, ap);
        putchar('\n');
        fflush(stdout);
    } else {
        vsyslog(LOG_DEBUG, fmt, ap);
    }
    va_end(ap);
}

/* Monotonic time in milliseconds */
static uint64_t get_monotonic_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) == 0) {
        return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
    }
    struct sysinfo si;
    if (sysinfo(&si) == 0) {
        return (uint64_t)si.uptime * 1000ULL;
    }
    return 0;
}

static void put_le16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v & 0xff);
    p[1] = (uint8_t)((v >> 8) & 0xff);
}

static uint16_t get_le16(const uint8_t *p)
{
    return (uint16_t)(p[0] | (p[1] << 8));
}

static int32_t get_le32(const uint8_t *p)
{
    uint32_t v = (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
                 ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
    return (int32_t)v;
}

/* Request IDs count from 0xa6 up to 0xff and wrap back to 0xa6 */
static uint8_t get_next_req_id(void)
{
    uint8_t id = g_req_id++;
    if (g_req_id < CMD_ID_START) {
        g_req_id = CMD_ID_START;
    }
    return id;
}

/* Signal handlers */
static void handle_signal(int sig)
{
    if (sig == SIGHUP) {
        g_reload_requested = 1;
    } else {
        g_running = 0;
    }
}

/* Hex dump helper (for debug mode) */
static void debug_hexdump(const char *label, const uint8_t *p, size_t len)
{
    if (g_cfg.verbose < 2 || !g_cfg.foreground) return;
    printf("    %s (%zu bytes):\n", label, len);
    for (size_t i = 0; i < len; i += 16) {
        printf("      %04zx  ", i);
        for (size_t j = 0; j < 16; j++) {
            if (i + j < len) printf("%02x ", p[i + j]);
            else printf("   ");
            if (j == 7) printf(" ");
        }
        printf(" |");
        for (size_t j = 0; j < 16 && i + j < len; j++) {
            uint8_t c = p[i + j];
            printf("%c", (c >= 0x20 && c < 0x7f) ? (char)c : '.');
        }
        printf("|\n");
    }
}

/* Check if payload contains Wi-Fi credentials or keys to mask in debug logs */
static bool is_sensitive_payload(const uint8_t *p, size_t len)
{
    if (len <= DATA_OFF || p[1] != MT_CMD_REQ || p[8] != MAGIC) return false;
    uint16_t cmd = get_le16(&p[9]);
    return (cmd == CMD_SET_WIFI || cmd == CMD_SET_ID);
}

/* Message builders */
static size_t build_simple(uint8_t *p, uint8_t type, uint8_t id)
{
    memset(p, 0, OUTER_HDR_LEN);
    p[0] = MAGIC;
    p[1] = type;
    p[2] = id;
    return OUTER_HDR_LEN;
}

static size_t build_cmd(uint8_t *p, uint8_t outer_type, uint8_t id, uint16_t seq16,
                        uint16_t cmd, const uint8_t *data, uint16_t dlen)
{
    uint16_t inner = (uint16_t)(INNER_HDR_LEN + dlen);
    memset(p, 0, DATA_OFF);
    p[0] = MAGIC;
    p[1] = outer_type;
    p[2] = id;
    put_le16(&p[4], seq16);
    put_le16(&p[6], inner);
    p[8] = MAGIC;
    put_le16(&p[9], cmd);
    put_le16(&p[14], inner);
    if (dlen && data) memcpy(&p[DATA_OFF], data, dlen);
    return (size_t)(OUTER_HDR_LEN + inner);
}

/* The 16-bit "cmd" field of build_cmd is <checksum> | <command> << 8. The
 * checksum is the low byte of the sum of inner bytes 2..end: the command,
 * the inner length and the data. */
static uint16_t cmd_with_checksum(uint8_t cmd, const uint8_t *data, uint16_t dlen)
{
    uint16_t inner = (uint16_t)(INNER_HDR_LEN + dlen);
    unsigned sum = cmd + (inner & 0xff) + (inner >> 8);
    for (uint16_t i = 0; i < dlen; i++) sum += data[i];
    return (uint16_t)(((uint16_t)cmd << 8) | (sum & 0xff));
}

/* Transmit framed message via Netlink socket */
static int nl_send(const uint8_t *payload, size_t payload_len)
{
    if (g_nl_fd < 0) return -1;

    struct nlmsghdr nlh;
    struct sockaddr_nl dst;
    struct iovec iov[2];
    struct msghdr msg;

    memset(&nlh, 0, sizeof(nlh));
    nlh.nlmsg_len   = (uint32_t)NLMSG_LENGTH((uint32_t)payload_len);
    nlh.nlmsg_type  = 0;
    nlh.nlmsg_flags = 0;
    nlh.nlmsg_seq   = 0;
    nlh.nlmsg_pid   = g_local_pid;

    memset(&dst, 0, sizeof(dst));
    dst.nl_family = AF_NETLINK;

    iov[0].iov_base = &nlh;
    iov[0].iov_len  = sizeof(nlh);
    iov[1].iov_base = (void *)payload;
    iov[1].iov_len  = payload_len;

    memset(&msg, 0, sizeof(msg));
    msg.msg_name    = &dst;
    msg.msg_namelen = sizeof(dst);
    msg.msg_iov     = iov;
    msg.msg_iovlen  = 2;

    if (sendmsg(g_nl_fd, &msg, 0) < 0) {
        log_msg(LOG_ERR, "sendmsg failed: %s", strerror(errno));
        return -1;
    }

    if (g_cfg.verbose >= 2) {
        if (is_sensitive_payload(payload, payload_len)) {
            debug_hexdump("TX header (data masked)", payload, DATA_OFF);
        } else {
            debug_hexdump("TX", payload, payload_len);
        }
    }
    return 0;
}

/* Protocol send actions */
static int send_simple(uint8_t type, uint8_t id)
{
    uint8_t p[OUTER_HDR_LEN];
    size_t n = build_simple(p, type, id);
    return nl_send(p, n);
}

static int send_command_t(uint8_t outer_type, uint16_t cmd,
                          const uint8_t *data, uint16_t dlen)
{
    uint8_t p[MAX_PAYLOAD];
    size_t n = build_cmd(p, outer_type, get_next_req_id(), 0, cmd, data, dlen);
    return nl_send(p, n);
}

static int send_command(uint16_t cmd, const uint8_t *data, uint16_t dlen)
{
    return send_command_t(MT_CMD_REQ, cmd, data, dlen);
}

/* Acknowledge a device-originated event: type 2, event id echoed, seq=1 */
static void send_event_ack(uint8_t event_id, uint16_t cmd)
{
    uint8_t p[DATA_OFF];
    size_t n = build_cmd(p, MT_CMD_ACK, event_id, 1, cmd, NULL, 0);
    nl_send(p, n);
    g_state.events_acked++;
    log_debug("Acked device event 0x%04x (id=0x%02x)", cmd, event_id);
}

/* Heartbeat and status polling actions */
static int send_heartbeat(void)
{
    g_state.hb_sent++;
    log_debug("Sending 1Hz heartbeat (seq=%u)", g_state.hb_sent);
    return send_simple(MT_HEARTBEAT, 0);
}

static int send_status_poll(void)
{
    g_state.poll_sent++;
    log_debug("Sending status poll 0x%04x (seq=%u)", CMD_STATUS, g_state.poll_sent);
    return send_command(CMD_STATUS, NULL, 0);
}

/* Wi-Fi credentials command (0x0815) */
static int send_credentials(const char *ssid, const char *key)
{
    uint8_t data[SSID_FIELD_LEN + KEY_FIELD_LEN];
    memset(data, 0, sizeof(data));

    size_t sl = strlen(ssid);
    size_t kl = strlen(key);
    if (sl > SSID_FIELD_LEN - 1) sl = SSID_FIELD_LEN - 1;
    if (kl > KEY_FIELD_LEN - 1)  kl = KEY_FIELD_LEN - 1;

    memcpy(&data[0], ssid, sl);
    memcpy(&data[SSID_FIELD_LEN], key, kl);

    log_msg(LOG_INFO, "Transmitting Wi-Fi credentials (0x0815) for SSID: %s", ssid);
    int rc = send_command(CMD_SET_WIFI, data, (uint16_t)sizeof(data));
    memset(data, 0, sizeof(data)); /* wipe from memory */
    return rc;
}

/* Start the open softAP (0x07). The chip answers with its AP MAC (type 3)
 * and AP address (type 5), which land in the status file. */
static int send_softap(const char *ssid)
{
    uint8_t data[SOFTAP_SSID_LEN];
    memset(data, 0, sizeof(data));
    size_t sl = strlen(ssid);
    if (sl > SOFTAP_SSID_LEN - 1) sl = SOFTAP_SSID_LEN - 1;
    memcpy(data, ssid, sl);
    log_msg(LOG_INFO, "Starting softAP (0x07), SSID: %s", ssid);
    return send_command(cmd_with_checksum(CMDB_SOFTAP, data, sizeof(data)), data, sizeof(data));
}

/* Disconnect (0x09): drops the station link, or stops the softAP. The chip
 * then reports its station MAC and IP 0.0.0.0. */
static int send_disconnect(void)
{
    log_msg(LOG_INFO, "Sending disconnect (0x09)");
    return send_command(cmd_with_checksum(CMDB_DISCONNECT, NULL, 0), NULL, 0);
}

/* Device ID command (0x2f20) */
static int send_device_id(const char *id)
{
    uint8_t data[ID_FIELD_LEN];
    memset(data, 0, sizeof(data));
    size_t l = strlen(id);
    if (l > ID_FIELD_LEN - 1) l = ID_FIELD_LEN - 1;
    memcpy(data, id, l);

    log_msg(LOG_INFO, "Sending device ID (0x2f20)");
    return send_command(CMD_SET_ID, data, (uint16_t)sizeof(data));
}

/* Stock preamble sequence (0x1623, 0x1541, 0x1d29) */
static void send_preamble_sequence(void)
{
    static const uint8_t d_1623[] = { 0x01, 0x00, 0x00, 0x00 };
    static const uint8_t d_1541[] = { 0x03, 0x00, 0x14, 0x01, 0x00, 0x00,
                                      0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
    static const uint8_t d_1d29[] = { 0x00, 0x00, 0x00, 0x00 };

    log_msg(LOG_INFO, "Sending stock preamble commands");
    send_command_t(MT_CMD_REQ_ALT, 0x1623, d_1623, (uint16_t)sizeof(d_1623));
    usleep(100000);
    send_command_t(MT_CMD_REQ_ALT, 0x1541, d_1541, (uint16_t)sizeof(d_1541));
    usleep(100000);
    send_command(0x1d29, d_1d29, (uint16_t)sizeof(d_1d29));
    usleep(100000);
}

/* Write atomic status file for external consumption (e.g. Thingino scripts) */
static void write_status_file(void)
{
    if (!g_cfg.status_file[0]) return;

    char tmp_path[280];
    snprintf(tmp_path, sizeof(tmp_path), "%s.tmp.%d", g_cfg.status_file, (int)getpid());

    FILE *fp = fopen(tmp_path, "w");
    if (!fp) {
        log_msg(LOG_WARNING, "Failed to open status file %s: %s", tmp_path, strerror(errno));
        return;
    }

    const char *state_str = "UNKNOWN";
    switch (g_state.link_state) {
        case LINK_STATE_CONNECTED:    state_str = "CONNECTED"; break;
        case LINK_STATE_CONNECTING:   state_str = "CONNECTING"; break;
        case LINK_STATE_DISCONNECTED: state_str = "DISCONNECTED"; break;
        default:                      state_str = "UNKNOWN"; break;
    }

    uint64_t now_ms = get_monotonic_ms();
    uint32_t uptime_s = (uint32_t)((now_ms - g_state.start_ms) / 1000ULL);
    uint32_t last_seen_s = g_state.last_rx_ms ? (uint32_t)((now_ms - g_state.last_rx_ms) / 1000ULL) : 0;

    fprintf(fp, "STATE=%s\n", state_str);
    fprintf(fp, "STATE_ID=%u\n", g_state.link_state);
    fprintf(fp, "MODE=%s\n", g_state.ap_mode ? "AP" : "STA");
    if (g_state.has_link_state) {
        fprintf(fp, "RSSI=%d\n", g_state.rssi);
    } else {
        fprintf(fp, "RSSI=0\n");
    }

    if (g_state.has_mac) {
        fprintf(fp, "MAC=%02X:%02X:%02X:%02X:%02X:%02X\n",
                g_state.mac[0], g_state.mac[1], g_state.mac[2],
                g_state.mac[3], g_state.mac[4], g_state.mac[5]);
    } else {
        fprintf(fp, "MAC=00:00:00:00:00:00\n");
    }

    if (g_state.has_ip) {
        fprintf(fp, "IP=%u.%u.%u.%u\n",
                g_state.ip[0], g_state.ip[1], g_state.ip[2], g_state.ip[3]);
        fprintf(fp, "NETMASK=%u.%u.%u.%u\n",
                g_state.mask[0], g_state.mask[1], g_state.mask[2], g_state.mask[3]);
        fprintf(fp, "GATEWAY=%u.%u.%u.%u\n",
                g_state.gw[0], g_state.gw[1], g_state.gw[2], g_state.gw[3]);
        fprintf(fp, "DNS=%u.%u.%u.%u\n",
                g_state.dns[0], g_state.dns[1], g_state.dns[2], g_state.dns[3]);
        fprintf(fp, "DNS2=%u.%u.%u.%u\n",
                g_state.dns2[0], g_state.dns2[1], g_state.dns2[2], g_state.dns2[3]);
    } else {
        fprintf(fp, "IP=0.0.0.0\n");
        fprintf(fp, "NETMASK=0.0.0.0\n");
        fprintf(fp, "GATEWAY=0.0.0.0\n");
        fprintf(fp, "DNS=0.0.0.0\n");
        fprintf(fp, "DNS2=0.0.0.0\n");
    }

    fprintf(fp, "HB_SENT=%u\n", g_state.hb_sent);
    fprintf(fp, "HB_RECV=%u\n", g_state.hb_recv);
    fprintf(fp, "POLL_SENT=%u\n", g_state.poll_sent);
    fprintf(fp, "POLL_RECV=%u\n", g_state.poll_recv);
    fprintf(fp, "EVENTS_RECV=%u\n", g_state.events_recv);
    fprintf(fp, "EVENTS_ACKED=%u\n", g_state.events_acked);
    fprintf(fp, "UPTIME_S=%u\n", uptime_s);
    fprintf(fp, "LAST_SEEN_S=%u\n", last_seen_s);

    fclose(fp);

    /* Atomic rename */
    if (rename(tmp_path, g_cfg.status_file) < 0) {
        log_msg(LOG_WARNING, "Failed to update status file %s: %s", g_cfg.status_file, strerror(errno));
        unlink(tmp_path);
    }
}

/* Parse and handle incoming Netlink messages */
static void handle_incoming_payload(const uint8_t *p, size_t len)
{
    g_state.last_rx_ms = get_monotonic_ms();

    if (g_cfg.verbose >= 2) {
        debug_hexdump("RX", p, len);
    }

    if (len < OUTER_HDR_LEN) {
        log_msg(LOG_WARNING, "Received runt message (%zu bytes)", len);
        return;
    }

    if (p[0] != MAGIC) {
        log_msg(LOG_WARNING, "Received message with invalid magic 0x%02x", p[0]);
        return;
    }

    uint8_t  type = p[1];
    uint8_t  id   = p[2];
    uint16_t seq  = get_le16(&p[4]);
    uint16_t olen = get_le16(&p[6]);

    log_debug("<- type=%u id=0x%02x seq=%u olen=%u total=%zu",
              type, id, seq, olen, len);

    switch (type) {
        case MT_HELLO:
            log_msg(LOG_INFO, "Hi3861L hello acknowledged (32-byte info received)");
            break;

        case MT_GET_MAC:
            if (len >= 14) {
                memcpy(g_state.mac, &p[8], 6);
                g_state.has_mac = true;
                log_msg(LOG_INFO, "Device MAC: %02X:%02X:%02X:%02X:%02X:%02X",
                        g_state.mac[0], g_state.mac[1], g_state.mac[2],
                        g_state.mac[3], g_state.mac[4], g_state.mac[5]);
                write_status_file();
            }
            break;

        case MT_GET_IP:
            if (len >= 24) {
                memcpy(g_state.ip,   &p[8], 4);
                memcpy(g_state.gw,   &p[12], 4);
                memcpy(g_state.mask, &p[16], 4);
                memcpy(g_state.dns,  &p[20], 4);
                /* The reply carries two DNS servers (inner length 20). The first
                 * can be the router's IPv6 server cut to 4 bytes (seen on
                 * hardware: 2606:380:... reported as 38.6.3.128), so keep both. */
                if (len >= 28)
                    memcpy(g_state.dns2, &p[24], 4);
                else
                    memset(g_state.dns2, 0, 4);

                bool non_zero = (g_state.ip[0] || g_state.ip[1] || g_state.ip[2] || g_state.ip[3]);
                g_state.has_ip = non_zero;

                if (non_zero) {
                    log_msg(LOG_INFO, "Network IP lease: %u.%u.%u.%u (gw: %u.%u.%u.%u, mask: %u.%u.%u.%u, dns: %u.%u.%u.%u)",
                            g_state.ip[0], g_state.ip[1], g_state.ip[2], g_state.ip[3],
                            g_state.gw[0], g_state.gw[1], g_state.gw[2], g_state.gw[3],
                            g_state.mask[0], g_state.mask[1], g_state.mask[2], g_state.mask[3],
                            g_state.dns[0], g_state.dns[1], g_state.dns[2], g_state.dns[3]);
                } else {
                    log_debug("IP lease reply received (all zeros, not connected yet)");
                }
                write_status_file();
            }
            break;

        case MT_HEARTBEAT:
            g_state.hb_recv++;
            log_debug("Heartbeat reply received (hb_recv=%u)", g_state.hb_recv);
            break;

        case MT_CMD_ACK:
        case MT_CMD_ACK_ALT:
            if (len >= DATA_OFF && p[8] == MAGIC) {
                uint16_t cmd = get_le16(&p[9]);
                log_debug("Command reply for 0x%04x (id=0x%02x)", cmd, id);

                if (g_reply.want && p[10] == g_reply.want && !g_reply.got) {
                    uint16_t inner = get_le16(&p[14]);
                    size_t dlen = inner > INNER_HDR_LEN ? inner - INNER_HDR_LEN : 0;
                    if (dlen > len - DATA_OFF) dlen = len - DATA_OFF;
                    if (dlen > sizeof(g_reply.data)) dlen = sizeof(g_reply.data);
                    memcpy(g_reply.data, &p[DATA_OFF], dlen);
                    g_reply.dlen = (uint16_t)dlen;
                    g_reply.got = true;
                }

                if (cmd == CMD_STATUS && len >= DATA_OFF + 8) {
                    uint8_t old_state = g_state.link_state;
                    g_state.link_state = p[16];
                    g_state.rssi = get_le32(&p[20]);
                    g_state.has_link_state = true;
                    g_state.poll_recv++;
                    /* Joined a network: the chip has left AP mode. */
                    if (g_state.link_state == LINK_STATE_CONNECTED)
                        g_state.ap_mode = false;

                    if (old_state != g_state.link_state) {
                        const char *s = (g_state.link_state == LINK_STATE_CONNECTED) ? "CONNECTED" :
                                        (g_state.link_state == LINK_STATE_CONNECTING) ? "CONNECTING" : "DISCONNECTED";
                        log_msg(LOG_INFO, "Wi-Fi link state changed: %s (%u), RSSI: %d dBm",
                                s, g_state.link_state, g_state.rssi);
                    }
                    write_status_file();
                }
            }
            break;

        case MT_CMD_REQ:
            /* Device-originated event */
            g_state.events_recv++;
            if (len >= DATA_OFF && p[8] == MAGIC) {
                uint16_t cmd = get_le16(&p[9]);
                log_msg(LOG_INFO, "Device event received: cmd=0x%04x, id=0x%02x", cmd, id);

                if (cmd == CMD_LINK_EVENT && len >= DATA_OFF + 8) {
                    g_state.link_state = p[16];
                    g_state.rssi = get_le32(&p[20]);
                    g_state.has_link_state = true;
                    log_msg(LOG_INFO, "Link event: state=%u, RSSI=%d dBm",
                            g_state.link_state, g_state.rssi);
                    write_status_file();
                }

                /* Crucial: acknowledge device event with type 2 */
                send_event_ack(id, cmd);
            }
            break;

        default:
            log_debug("Unhandled message type %u", type);
            break;
    }
}

/* Drain pending messages on Netlink socket up to timeout_ms */
static int drain_messages(int timeout_ms)
{
    uint8_t buf[2048];
    struct sockaddr_nl from;
    struct iovec iov;
    struct msghdr msg;
    int count = 0;

    for (;;) {
        struct pollfd pfd = { .fd = g_nl_fd, .events = POLLIN };
        int pr = poll(&pfd, 1, timeout_ms);
        if (pr <= 0) break;

        memset(&from, 0, sizeof(from));
        iov.iov_base = buf;
        iov.iov_len  = sizeof(buf);
        memset(&msg, 0, sizeof(msg));
        msg.msg_name    = &from;
        msg.msg_namelen = sizeof(from);
        msg.msg_iov     = &iov;
        msg.msg_iovlen  = 1;

        ssize_t n = recvmsg(g_nl_fd, &msg, 0);
        if (n <= 0) break;

        if ((size_t)n > sizeof(struct nlmsghdr)) {
            handle_incoming_payload(buf + sizeof(struct nlmsghdr),
                                   (size_t)n - sizeof(struct nlmsghdr));
        }
        count++;
        timeout_ms = 50; /* short timeout for remaining back-to-back packets */
    }
    return count;
}

/* Send a command and wait up to timeout_ms for its reply. Everything else
 * that arrives meanwhile goes through the normal handler. */
static int request_reply(uint8_t cmd, const uint8_t *data, uint16_t dlen, int timeout_ms)
{
    g_reply.want = cmd;
    g_reply.got = false;
    g_reply.dlen = 0;
    if (send_command(cmd_with_checksum(cmd, data, dlen), data, dlen) < 0) {
        g_reply.want = 0;
        return -1;
    }
    uint64_t end = get_monotonic_ms() + (uint64_t)timeout_ms;
    while (!g_reply.got) {
        uint64_t now = get_monotonic_ms();
        if (now >= end) break;
        drain_messages((int)(end - now));
    }
    g_reply.want = 0;
    return g_reply.got ? 0 : -1;
}

/* wpa_supplicant-style flags for the chip's auth value, so the portal's
 * scan_results parser can be reused. 2 = WPA2-PSK is CONFIRMED (four WPA2
 * networks, 2026-12-24). The other values follow the usual HiSilicon
 * security enum order (open, WEP, WPA2-PSK, WPA/WPA2 mix, WPA-PSK, ...):
 * INFERENCE. Unknown values are shown as WPA2 so the page asks for a
 * password. The raw value is kept as [HI-AUTH-n]. */
static const char *scan_auth_flags(uint32_t auth)
{
    static char buf[48];
    const char *f;
    switch (auth) {
        case 0:  f = "[ESS]"; break;
        case 1:  f = "[WEP][ESS]"; break;
        case 4:  f = "[WPA-PSK-CCMP][ESS]"; break;
        default: f = "[WPA2-PSK-CCMP][ESS]"; break;
    }
    snprintf(buf, sizeof(buf), "%s[HI-AUTH-%u]", f, auth);
    return buf;
}

static unsigned channel_to_freq(unsigned ch)
{
    if (ch == 14) return 2484;
    if (ch >= 1 && ch <= 13) return 2407 + 5 * ch;
    return 0;
}

/* Scan and write the results to fd in `wpa_cli scan_results` format:
 * a header line, then bssid, frequency, signal (dBm), flags, ssid. */
static void do_scan(int fd)
{
    char out[4096];
    size_t o = 0;

    log_msg(LOG_INFO, "Wi-Fi scan requested (0x3e)");
    if (request_reply(CMDB_SCAN, NULL, 0, 8000) != 0) {
        const char *resp = "ERR No reply to the scan request\n";
        if (write(fd, resp, strlen(resp)) < 0) { /* ignore */ }
        return;
    }

    o += (size_t)snprintf(out + o, sizeof(out) - o,
                          "bssid / frequency / signal level / flags / ssid\n");
    unsigned count = 0;
    for (unsigned idx = 0; idx < SCAN_MAX_RESULTS; idx++) {
        uint8_t q[4] = { (uint8_t)idx, 0, 0, 0 };
        if (request_reply(CMDB_SCAN_RESULT, q, sizeof(q), 1000) != 0) break;
        if (g_reply.dlen < SCAN_RECORD_LEN) break;
        const uint8_t *r = g_reply.data;

        char ssid[33];
        memcpy(ssid, &r[SCAN_REC_SSID], 32);
        ssid[32] = '\0';
        for (char *c = ssid; *c; c++)
            if ((unsigned char)*c < 0x20 || *c == 0x7f) *c = '?';
        const uint8_t *b = &r[SCAN_REC_BSSID];
        if (!ssid[0] && !(b[0] | b[1] | b[2] | b[3] | b[4] | b[5])) break;

        unsigned ch = r[SCAN_REC_CHANNEL];
        uint32_t auth = (uint32_t)get_le32(&r[SCAN_REC_AUTH]);
        int32_t rssi = get_le32(&r[SCAN_REC_RSSI]);
        log_debug("scan[%u] ch=%u auth=%u rssi=%d ssid=%s", idx, ch, auth, rssi, ssid);
        if (o + 128 < sizeof(out))
            o += (size_t)snprintf(out + o, sizeof(out) - o,
                                  "%02x:%02x:%02x:%02x:%02x:%02x\t%u\t%d\t%s\t%s\n",
                                  b[0], b[1], b[2], b[3], b[4], b[5],
                                  channel_to_freq(ch), rssi, scan_auth_flags(auth), ssid);
        count++;
    }
    log_msg(LOG_INFO, "Wi-Fi scan: %u result(s)", count);
    write_status_file();
    if (write(fd, out, o) < 0) { /* ignore */ }
}

/* Parse credentials from a simple key=value or wpa_supplicant.conf file */
static int load_config_file(const char *path, char *out_ssid, char *out_key)
{
    FILE *fp = fopen(path, "r");
    if (!fp) {
        log_msg(LOG_ERR, "Cannot open config file %s: %s", path, strerror(errno));
        return -1;
    }

    char line[256];
    out_ssid[0] = '\0';
    out_key[0] = '\0';

    while (fgets(line, sizeof(line), fp)) {
        char *p = line;
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '#' || *p == '\0' || *p == '\n') continue;

        if (strncasecmp(p, "ssid=", 5) == 0) {
            char *val = p + 5;
            while (*val == ' ' || *val == '"') val++;
            char *end = val + strlen(val);
            while (end > val && (*(end-1) == '\n' || *(end-1) == '\r' || *(end-1) == '"' || *(end-1) == ' ')) {
                *(--end) = '\0';
            }
            strncpy(out_ssid, val, SSID_FIELD_LEN - 1);
            out_ssid[SSID_FIELD_LEN - 1] = '\0';
        } else if (strncasecmp(p, "psk=", 4) == 0 ||
                   strncasecmp(p, "key=", 4) == 0 ||
                   strncasecmp(p, "password=", 9) == 0) {
            char *val = strchr(p, '=') + 1;
            while (*val == ' ' || *val == '"') val++;
            char *end = val + strlen(val);
            while (end > val && (*(end-1) == '\n' || *(end-1) == '\r' || *(end-1) == '"' || *(end-1) == ' ')) {
                *(--end) = '\0';
            }
            strncpy(out_key, val, KEY_FIELD_LEN - 1);
            out_key[KEY_FIELD_LEN - 1] = '\0';
        }
    }
    fclose(fp);

    if (out_ssid[0]) {
        return 0;
    }
    return -1;
}

/* PID file management */
static int write_pid_file(const char *path)
{
    FILE *fp = fopen(path, "w");
    if (!fp) {
        /* If default in /var/run failed, try fallback in /tmp */
        if (strcmp(path, DEFAULT_PID_FILE) == 0) {
            fp = fopen(FALLBACK_PID_FILE, "w");
            if (fp) {
                path = FALLBACK_PID_FILE;
            }
        }
    }
    if (!fp) {
        log_msg(LOG_WARNING, "Failed to create pidfile %s: %s", path, strerror(errno));
        return -1;
    }
    fprintf(fp, "%d\n", (int)getpid());
    fclose(fp);
    g_actual_pid_file = path;
    return 0;
}

static void remove_pid_file(void)
{
    if (g_actual_pid_file) {
        unlink(g_actual_pid_file);
        g_actual_pid_file = NULL;
    }
}

/* UNIX control socket management */
static int init_control_socket(void)
{
    struct sockaddr_un sun;
    const char *paths[] = { g_cfg.sock_file, FALLBACK_SOCK_FILE, NULL };

    for (int i = 0; paths[i]; i++) {
        const char *p = paths[i];
        unlink(p);

        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) continue;

        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        strncpy(sun.sun_path, p, sizeof(sun.sun_path) - 1);

        if (bind(fd, (struct sockaddr *)&sun, sizeof(sun)) < 0) {
            close(fd);
            continue;
        }

        if (listen(fd, 5) < 0) {
            close(fd);
            unlink(p);
            continue;
        }

        /* Non-blocking socket */
        int flags = fcntl(fd, F_GETFL, 0);
        if (flags >= 0) fcntl(fd, F_SETFL, flags | O_NONBLOCK);

        /* Set permissions so any process can send commands */
        chmod(p, 0666);

        g_ctl_fd = fd;
        g_actual_sock_file = p;
        strncpy(g_cfg.sock_file, p, sizeof(g_cfg.sock_file) - 1);
        log_msg(LOG_INFO, "Control socket initialized at %s", p);
        return 0;
    }

    log_msg(LOG_WARNING, "Failed to create control socket at %s or %s: %s",
            g_cfg.sock_file, FALLBACK_SOCK_FILE, strerror(errno));
    return -1;
}

static void remove_control_socket(void)
{
    if (g_ctl_fd >= 0) {
        close(g_ctl_fd);
        g_ctl_fd = -1;
    }
    if (g_actual_sock_file) {
        unlink(g_actual_sock_file);
        g_actual_sock_file = NULL;
    }
}

/* Handle incoming client commands on the UNIX control socket */
static void handle_control_connection(void)
{
    if (g_ctl_fd < 0) return;

    int cfd = accept(g_ctl_fd, NULL, NULL);
    if (cfd < 0) return;

    char buf[512];
    ssize_t n = read(cfd, buf, sizeof(buf) - 1);
    if (n <= 0) {
        close(cfd);
        return;
    }
    buf[n] = '\0';

    while (n > 0 && (buf[n - 1] == '\n' || buf[n - 1] == '\r')) {
        buf[--n] = '\0';
    }

    log_debug("Control command received: %s", buf);

    if (strncasecmp(buf, "SET_WIFI ", 9) == 0) {
        char *params = buf + 9;
        while (*params == ' ' || *params == '\t') params++;

        char new_ssid[SSID_FIELD_LEN] = {0};
        char new_key[KEY_FIELD_LEN] = {0};

        /* Split by tab if present, else by space */
        char *tab = strchr(params, '\t');
        if (tab) {
            *tab = '\0';
            safe_strcpy(new_ssid, params, sizeof(new_ssid));
            safe_strcpy(new_key, tab + 1, sizeof(new_key));
        } else {
            char *sp = strchr(params, ' ');
            if (sp) {
                *sp = '\0';
                safe_strcpy(new_ssid, params, sizeof(new_ssid));
                char *k = sp + 1;
                while (*k == ' ') k++;
                safe_strcpy(new_key, k, sizeof(new_key));
            }
        }

        if (new_ssid[0]) {
            log_msg(LOG_INFO, "Applying new Wi-Fi credentials via control socket (SSID: %s)", new_ssid);
            safe_strcpy(g_cfg.ssid, new_ssid, sizeof(g_cfg.ssid));
            safe_strcpy(g_cfg.key, new_key, sizeof(g_cfg.key));
            g_cfg.has_credentials = true;
            g_state.ap_mode = false;    /* credentials move the chip to station mode */

            send_credentials(new_ssid, new_key);
            drain_messages(200);

            const char *resp = "OK Credentials applied\n";
            if (write(cfd, resp, strlen(resp)) < 0) { /* ignore */ }
        } else {
            const char *resp = "ERR Missing SSID or passphrase\n";
            if (write(cfd, resp, strlen(resp)) < 0) { /* ignore */ }
        }
    } else if (strcasecmp(buf, "RELOAD") == 0) {
        const char *cf = g_cfg.config_file[0] ? g_cfg.config_file : "/etc/wpa_supplicant.conf";
        log_msg(LOG_INFO, "Reloading config file (%s) via control socket", cf);

        if (load_config_file(cf, g_cfg.ssid, g_cfg.key) == 0) {
            g_cfg.has_credentials = true;
            g_state.ap_mode = false;
            send_credentials(g_cfg.ssid, g_cfg.key);
            drain_messages(200);
            const char *resp = "OK Config reloaded and applied\n";
            if (write(cfd, resp, strlen(resp)) < 0) { /* ignore */ }
        } else {
            const char *resp = "ERR Failed to load config file\n";
            if (write(cfd, resp, strlen(resp)) < 0) { /* ignore */ }
        }
    } else if (strncasecmp(buf, "AP_START ", 9) == 0) {
        const char *ssid = buf + 9;
        while (*ssid == ' ') ssid++;
        size_t sl = strlen(ssid);
        if (sl == 0 || sl >= SOFTAP_SSID_LEN) {
            const char *resp = "ERR SSID must be 1..31 bytes\n";
            if (write(cfd, resp, strlen(resp)) < 0) { /* ignore */ }
        } else {
            g_state.ap_mode = true;
            g_state.has_ip = false;
            send_softap(ssid);
            drain_messages(300);
            write_status_file();
            const char *resp = "OK softAP started\n";
            if (write(cfd, resp, strlen(resp)) < 0) { /* ignore */ }
        }
    } else if (strcasecmp(buf, "AP_STOP") == 0) {
        send_disconnect();
        g_state.ap_mode = false;
        drain_messages(300);
        write_status_file();
        const char *resp = "OK softAP stopped\n";
        if (write(cfd, resp, strlen(resp)) < 0) { /* ignore */ }
    } else if (strcasecmp(buf, "SCAN") == 0) {
        do_scan(cfd);
    } else if (strcasecmp(buf, "STATUS") == 0) {
        char resp[512];
        const char *state_str = (g_state.link_state == LINK_STATE_CONNECTED) ? "CONNECTED" :
                                (g_state.link_state == LINK_STATE_CONNECTING) ? "CONNECTING" :
                                (g_state.link_state == LINK_STATE_DISCONNECTED) ? "DISCONNECTED" : "UNKNOWN";
        uint64_t now_ms = get_monotonic_ms();
        uint32_t uptime_s = (uint32_t)((now_ms - g_state.start_ms) / 1000ULL);

        snprintf(resp, sizeof(resp),
                 "STATE=%s\n"
                 "STATE_ID=%u\n"
                 "MODE=%s\n"
                 "RSSI=%d\n"
                 "MAC=%02X:%02X:%02X:%02X:%02X:%02X\n"
                 "IP=%u.%u.%u.%u\n"
                 "UPTIME_S=%u\n"
                 "HB_COUNT=%u\n",
                 state_str, g_state.link_state, g_state.ap_mode ? "AP" : "STA", g_state.rssi,
                 g_state.mac[0], g_state.mac[1], g_state.mac[2],
                 g_state.mac[3], g_state.mac[4], g_state.mac[5],
                 g_state.ip[0], g_state.ip[1], g_state.ip[2], g_state.ip[3],
                 uptime_s, g_state.hb_recv);
        if (write(cfd, resp, strlen(resp)) < 0) { /* ignore */ }
    } else if (strcasecmp(buf, "PING") == 0) {
        const char *resp = "PONG\n";
        if (write(cfd, resp, strlen(resp)) < 0) { /* ignore */ }
    } else {
        const char *resp = "ERR Unknown command\n";
        if (write(cfd, resp, strlen(resp)) < 0) { /* ignore */ }
    }

    close(cfd);
}

/* Initialize Netlink socket with optional retry loop */
static int init_netlink_socket(void)
{
    int retries = g_cfg.wait_module_sec;
    if (retries < 1) retries = 1;

    for (int attempt = 1; attempt <= retries; attempt++) {
        g_nl_fd = socket(AF_NETLINK, SOCK_RAW, NL_PROTO);
        if (g_nl_fd >= 0) break;

        if (attempt == 1) {
            log_msg(LOG_WARNING, "socket(AF_NETLINK, SOCK_RAW, %d) failed (%s); waiting for pps_devlink.ko...",
                    NL_PROTO, strerror(errno));
        }

        if (attempt < retries) {
            sleep(1);
        }
    }

    if (g_nl_fd < 0) {
        log_msg(LOG_ERR, "Failed to open Netlink protocol %d socket: %s", NL_PROTO, strerror(errno));
        log_msg(LOG_ERR, "Ensure pps_devlink.ko (or the Wi-Fi driver) is loaded.");
        return -1;
    }

    struct sockaddr_nl local;
    memset(&local, 0, sizeof(local));
    local.nl_family = AF_NETLINK;
    local.nl_pid    = g_cfg.nl_pid;

    if (bind(g_nl_fd, (struct sockaddr *)&local, sizeof(local)) < 0) {
        log_msg(LOG_ERR, "bind(nl_pid=%u) failed: %s%s", g_cfg.nl_pid, strerror(errno),
                errno == EADDRINUSE ? " (is another instance or ppsapp running?)" : "");
        close(g_nl_fd);
        g_nl_fd = -1;
        return -1;
    }

    socklen_t alen = sizeof(local);
    if (getsockname(g_nl_fd, (struct sockaddr *)&local, &alen) == 0) {
        g_local_pid = local.nl_pid;
    }
    log_msg(LOG_INFO, "Netlink socket initialized: proto=%d, nl_pid=%u", NL_PROTO, g_local_pid);
    return 0;
}

/* Startup commands sequence (hello, get MAC, get IP, optional credentials) */
static void run_startup_sequence(void)
{
    log_msg(LOG_INFO, "Executing Hi3861L startup sequence...");

    /* 1. Hello */
    log_debug("[startup] Sending hello (0x%02x)", HELLO_ID);
    send_simple(MT_HELLO, HELLO_ID);
    drain_messages(150);

    /* 2. Get MAC */
    log_debug("[startup] Sending get MAC");
    send_simple(MT_GET_MAC, 0);
    drain_messages(150);

    /* 3. Get IP */
    log_debug("[startup] Sending get IP");
    send_simple(MT_GET_IP, 0);
    drain_messages(150);

    /* 4. Optional preamble */
    if (g_cfg.send_preamble) {
        send_preamble_sequence();
        drain_messages(150);
    }

    /* 5. Optional Device ID */
    if (g_cfg.has_id) {
        send_device_id(g_cfg.dev_id);
        drain_messages(150);
    }

    /* 6. Optional Wi-Fi credentials */
    if (g_cfg.has_credentials) {
        send_credentials(g_cfg.ssid, g_cfg.key);
        drain_messages(300);
    }

    log_msg(LOG_INFO, "Startup sequence complete. Starting 1Hz heartbeat and %u ms status polling.",
            g_cfg.poll_interval_ms);
}

/* Framing self-test against stock trace bytes (for validation) */
static int hexcmp(const char *name, const uint8_t *got, size_t got_len, const char *want_hex)
{
    char buf[2 * MAX_PAYLOAD + 1];
    size_t i;
    for (i = 0; i < got_len && i < MAX_PAYLOAD; i++) sprintf(buf + 2 * i, "%02x", got[i]);
    buf[2 * i] = 0;
    if (strcmp(buf, want_hex) == 0) {
        printf("  [OK]   %s\n", name);
        return 0;
    }
    printf("  [FAIL] %s\n         got:  %s\n         want: %s\n", name, buf, want_hex);
    return 1;
}

static int run_framing_verification(void)
{
    uint8_t p[MAX_PAYLOAD];
    size_t n;
    int errors = 0;
    static const uint8_t d_1623[] = { 1, 0, 0, 0 };
    static const uint8_t d_1541[] = { 3, 0, 0x14, 1, 0, 0, 0, 0, 0, 0, 0, 0 };
    static const uint8_t d_zero4[] = { 0, 0, 0, 0 };
    uint8_t id32[ID_FIELD_LEN], cred[SSID_FIELD_LEN + KEY_FIELD_LEN];

    printf("Verifying Hi3861L framing byte-for-byte against stock trace:\n");
    n = build_simple(p, MT_HELLO, HELLO_ID);
    errors += hexcmp("hello (type 0, id 0xa5)", p, n, "5500a50000000000");

    n = build_simple(p, MT_GET_MAC, 0);
    errors += hexcmp("get MAC (type 3)", p, n, "5503000000000000");

    n = build_simple(p, MT_GET_IP, 0);
    errors += hexcmp("get IP (type 5)", p, n, "5505000000000000");

    /* Bytes sent to the chip on 2026-12-23 (aptest runs), where the chip
     * started the AP and, after the disconnect, stopped it. */
    {
        uint8_t ssid[SOFTAP_SSID_LEN] = "C2-APTEST";
        n = build_cmd(p, MT_CMD_REQ, 0xa8, 0, cmd_with_checksum(CMDB_SOFTAP, ssid, sizeof(ssid)),
                      ssid, sizeof(ssid));
        errors += hexcmp("softAP 0x07 (C2-APTEST)", p, n,
                         "5501a80000002800" "55a2070000002800"
                         "43322d4150544553540000000000000000000000000000000000000000000000");
        n = build_cmd(p, MT_CMD_REQ, 0xb3, 0, cmd_with_checksum(CMDB_DISCONNECT, NULL, 0), NULL, 0);
        errors += hexcmp("disconnect 0x09", p, n, "5501b30000000800" "5511090000000800");
        n = build_cmd(p, MT_CMD_REQ, 0xa9, 0, cmd_with_checksum(0x02, NULL, 0), NULL, 0);
        errors += hexcmp("checksum helper matches status poll 0x020a", p, n,
                         "5501a90000000800" "550a020000000800");
    }

    /* Scan: hand-computed from ppsapp's builders (inner length 8 and 12). */
    {
        static const uint8_t idx3[4] = { 3, 0, 0, 0 };
        n = build_cmd(p, MT_CMD_REQ, 0xb4, 0, cmd_with_checksum(CMDB_SCAN, NULL, 0), NULL, 0);
        errors += hexcmp("scan 0x3e", p, n, "5501b40000000800" "55463e0000000800");
        n = build_cmd(p, MT_CMD_REQ, 0xb5, 0, cmd_with_checksum(CMDB_SCAN_RESULT, idx3, 4), idx3, 4);
        errors += hexcmp("scan result 0x3f, index 3", p, n,
                         "5501b50000000c00" "554e3f0000000c00" "03000000");
    }

    n = build_simple(p, MT_HEARTBEAT, 0);
    errors += hexcmp("heartbeat (type 4)", p, n, "5504000000000000");

    n = build_cmd(p, MT_CMD_REQ_ALT, 0xa6, 0, 0x1623, d_1623, sizeof(d_1623));
    errors += hexcmp("cmd 0x1623", p, n, "5506a60000000c005523160000000c0001000000");

    n = build_cmd(p, MT_CMD_REQ_ALT, 0xa7, 0, 0x1541, d_1541, sizeof(d_1541));
    errors += hexcmp("cmd 0x1541", p, n, "5506a700000014005541150000001400030014010000000000000000");

    n = build_cmd(p, MT_CMD_REQ, 0xa8, 0, 0x1d29, d_zero4, sizeof(d_zero4));
    errors += hexcmp("cmd 0x1d29", p, n, "5501a80000000c0055291d0000000c0000000000");

    n = build_cmd(p, MT_CMD_REQ, 0xa9, 0, CMD_STATUS, NULL, 0);
    errors += hexcmp("status poll 0x020a", p, n, "5501a90000000800550a020000000800");

    memset(id32, 0, sizeof(id32));
    n = build_cmd(p, MT_CMD_REQ, 0xaa, 0, CMD_SET_ID, id32, sizeof(id32));
    errors += hexcmp("cmd 0x2f20 header", p, DATA_OFF, "5501aa000000280055202f0000002800");
    if (n != 48) errors++;

    memset(cred, 0, sizeof(cred));
    n = build_cmd(p, MT_CMD_REQ, 0xab, 0, CMD_SET_WIFI, cred, sizeof(cred));
    errors += hexcmp("cmd 0x0815 header", p, DATA_OFF, "5501ab00000008015515080000000801");
    if (n != 272) errors++;

    n = build_cmd(p, MT_CMD_ACK, 0x02, 1, CMD_LINK_EVENT, NULL, 0);
    errors += hexcmp("event ack 0x0af5", p, n, "550202000100080055f50a0000000800");

    if (errors == 0) {
        printf("All framing tests PASSED.\n");
        return 0;
    } else {
        printf("Framing test FAILED with %d errors.\n", errors);
        return 1;
    }
}

static void print_usage(const char *progname)
{
    fprintf(stderr,
        "Usage: %s [options]\n\n"
        "Hi3861L Netlink Control & Keepalive Daemon\n"
        "Prevents the 180s inactivity reset and manages Hi3861L Wi-Fi.\n\n"
        "Daemon options:\n"
        "  -f, --foreground         Run in foreground (do not daemonize)\n"
        "  -d, --daemon             Run in background as daemon (default)\n"
        "  -p, --pidfile <file>     PID file path (default: %s)\n"
        "  -u, --sockfile <file>    UNIX control socket path (default: %s)\n"
        "  -S, --status-file <file> Status file path (default: %s)\n"
        "  -w, --wait <sec>         Seconds to wait/retry for netlink socket (default: 10)\n"
        "  -n, --nl-pid <pid>       Netlink local port ID to bind (default: %u)\n"
        "  -v, --verbose            Increase verbosity (use twice for full hex dumps)\n"
        "\n"
        "Interval options:\n"
        "  -i, --hb-interval <ms>   Heartbeat interval in ms (default: 1000)\n"
        "  -j, --poll-interval <ms> Status poll interval in ms (default: 3000)\n"
        "\n"
        "Wi-Fi & Startup options:\n"
        "  -s, --ssid <ssid>        Wi-Fi network SSID\n"
        "  -k, --key <passphrase>   Wi-Fi WPA/WPA2 passphrase\n"
        "  -c, --config <file>      Read credentials from config file (wpa_supplicant.conf)\n"
        "  -I, --id <string>        Device ID string (cmd 0x2f20)\n"
        "  -P, --preamble           Send stock preamble commands (0x1623, 0x1541, 0x1d29)\n"
        "\n"
        "Miscellaneous:\n"
        "  -T, --verify-framing     Run framing verification against stock bytes and exit\n"
        "  -h, --help               Display this help text and exit\n",
        progname, DEFAULT_PID_FILE, DEFAULT_SOCK_FILE, DEFAULT_STATUS_FILE, STOCK_NL_PID);
}

int main(int argc, char **argv)
{
    /* Default configuration */
    memset(&g_cfg, 0, sizeof(g_cfg));
    g_cfg.foreground = false;
    g_cfg.daemonize = true;
    g_cfg.verbose = 0;
    g_cfg.nl_pid = STOCK_NL_PID;
    g_cfg.hb_interval_ms = 1000;
    g_cfg.poll_interval_ms = 3000;
    g_cfg.wait_module_sec = 10;
    g_cfg.send_preamble = false;
    strncpy(g_cfg.pid_file, DEFAULT_PID_FILE, sizeof(g_cfg.pid_file) - 1);
    strncpy(g_cfg.sock_file, DEFAULT_SOCK_FILE, sizeof(g_cfg.sock_file) - 1);
    strncpy(g_cfg.status_file, DEFAULT_STATUS_FILE, sizeof(g_cfg.status_file) - 1);

    memset(&g_state, 0, sizeof(g_state));
    g_state.link_state = LINK_STATE_UNKNOWN;

    static const struct option long_options[] = {
        {"foreground",     no_argument,       NULL, 'f'},
        {"daemon",         no_argument,       NULL, 'd'},
        {"pidfile",        required_argument, NULL, 'p'},
        {"sockfile",       required_argument, NULL, 'u'},
        {"status-file",    required_argument, NULL, 'S'},
        {"wait",           required_argument, NULL, 'w'},
        {"nl-pid",         required_argument, NULL, 'n'},
        {"verbose",        no_argument,       NULL, 'v'},
        {"hb-interval",    required_argument, NULL, 'i'},
        {"poll-interval",  required_argument, NULL, 'j'},
        {"ssid",           required_argument, NULL, 's'},
        {"key",            required_argument, NULL, 'k'},
        {"config",         required_argument, NULL, 'c'},
        {"id",             required_argument, NULL, 'I'},
        {"preamble",       no_argument,       NULL, 'P'},
        {"verify-framing", no_argument,       NULL, 'T'},
        {"help",           no_argument,       NULL, 'h'},
        {NULL, 0, NULL, 0}
    };

    int opt;
    while ((opt = getopt_long(argc, argv, "fdp:u:S:w:n:vi:j:s:k:c:I:PTh", long_options, NULL)) != -1) {
        switch (opt) {
            case 'f':
                g_cfg.foreground = true;
                g_cfg.daemonize = false;
                break;
            case 'd':
                g_cfg.daemonize = true;
                g_cfg.foreground = false;
                break;
            case 'p':
                strncpy(g_cfg.pid_file, optarg, sizeof(g_cfg.pid_file) - 1);
                break;
            case 'u':
                strncpy(g_cfg.sock_file, optarg, sizeof(g_cfg.sock_file) - 1);
                break;
            case 'S':
                strncpy(g_cfg.status_file, optarg, sizeof(g_cfg.status_file) - 1);
                break;
            case 'w':
                g_cfg.wait_module_sec = atoi(optarg);
                break;
            case 'n':
                g_cfg.nl_pid = (uint32_t)strtoul(optarg, NULL, 0);
                break;
            case 'v':
                g_cfg.verbose++;
                break;
            case 'i':
                g_cfg.hb_interval_ms = (uint32_t)atoi(optarg);
                if (g_cfg.hb_interval_ms < 100) g_cfg.hb_interval_ms = 100;
                break;
            case 'j':
                g_cfg.poll_interval_ms = (uint32_t)atoi(optarg);
                if (g_cfg.poll_interval_ms < 500) g_cfg.poll_interval_ms = 500;
                break;
            case 's':
                strncpy(g_cfg.ssid, optarg, SSID_FIELD_LEN - 1);
                g_cfg.has_credentials = true;
                break;
            case 'k':
                strncpy(g_cfg.key, optarg, KEY_FIELD_LEN - 1);
                break;
            case 'c':
                strncpy(g_cfg.config_file, optarg, sizeof(g_cfg.config_file) - 1);
                if (load_config_file(optarg, g_cfg.ssid, g_cfg.key) == 0) {
                    g_cfg.has_credentials = true;
                } else {
                    fprintf(stderr, "Failed to load credentials from %s\n", optarg);
                    return 1;
                }
                break;
            case 'I':
                strncpy(g_cfg.dev_id, optarg, ID_FIELD_LEN - 1);
                g_cfg.has_id = true;
                break;
            case 'P':
                g_cfg.send_preamble = true;
                break;
            case 'T':
                return run_framing_verification();
            case 'h':
                print_usage(argv[0]);
                return 0;
            default:
                print_usage(argv[0]);
                return 1;
        }
    }

    if (g_cfg.has_credentials && (!g_cfg.ssid[0] || !g_cfg.key[0])) {
        fprintf(stderr, "Error: Both SSID and key are required when credentials are enabled.\n");
        return 1;
    }

    /* Initialize syslog if running in background */
    if (!g_cfg.foreground) {
        openlog("hi3861d", LOG_PID | LOG_NDELAY, LOG_DAEMON);
    }

    log_msg(LOG_INFO, "Starting Hi3861L Netlink Daemon (pid: %d)", (int)getpid());

    /* Initialize Netlink connection */
    if (init_netlink_socket() < 0) {
        return 1;
    }

    /* Daemonize if requested */
    if (g_cfg.daemonize) {
        if (daemon(0, 0) < 0) {
            log_msg(LOG_ERR, "daemon(0, 0) failed: %s", strerror(errno));
            close(g_nl_fd);
            return 1;
        }
    }

    /* Write PID file */
    write_pid_file(g_cfg.pid_file);

    /* Initialize UNIX control socket for hi3861ctl */
    init_control_socket();

    /* Signal handlers */
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = handle_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* Do not set SA_RESTART so poll() returns EINTR */

    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT,  &sa, NULL);
    sigaction(SIGHUP,  &sa, NULL);
    signal(SIGPIPE, SIG_IGN);

    /* Record start time */
    g_state.start_ms = get_monotonic_ms();

    /* Initial status file */
    write_status_file();

    /* Run startup commands: hello, get MAC, get IP, optional credentials */
    run_startup_sequence();

    /* Main loop timing */
    uint64_t now_ms = get_monotonic_ms();
    uint64_t next_hb_ms = now_ms;
    uint64_t next_poll_ms = now_ms + g_cfg.poll_interval_ms;
    uint64_t next_status_refresh_ms = now_ms + 5000;

    log_msg(LOG_INFO, "Entering main polling loop.");

    while (g_running) {
        /* Check if SIGHUP reload was requested */
        if (g_reload_requested) {
            g_reload_requested = 0;
            const char *cf = g_cfg.config_file[0] ? g_cfg.config_file : "/etc/wpa_supplicant.conf";
            log_msg(LOG_INFO, "SIGHUP received: reloading Wi-Fi credentials from %s", cf);
            if (load_config_file(cf, g_cfg.ssid, g_cfg.key) == 0) {
                g_cfg.has_credentials = true;
                send_credentials(g_cfg.ssid, g_cfg.key);
                drain_messages(200);
            } else {
                log_msg(LOG_WARNING, "SIGHUP reload failed: could not load %s", cf);
            }
        }

        now_ms = get_monotonic_ms();

        /* 1. Check if 1Hz heartbeat is due */
        if (now_ms >= next_hb_ms) {
            send_heartbeat();
            next_hb_ms = now_ms + g_cfg.hb_interval_ms;
        }

        /* 2. Check if status poll (0x020a) is due */
        if (now_ms >= next_poll_ms) {
            send_status_poll();
            next_poll_ms = now_ms + g_cfg.poll_interval_ms;
        }

        /* 3. Refresh status file periodically (every 5 seconds) */
        if (now_ms >= next_status_refresh_ms) {
            write_status_file();
            next_status_refresh_ms = now_ms + 5000;
        }

        /* 4. Calculate timeout until next scheduled event */
        uint64_t next_event_ms = next_hb_ms < next_poll_ms ? next_hb_ms : next_poll_ms;
        int timeout_ms = 0;
        if (next_event_ms > now_ms) {
            uint64_t diff = next_event_ms - now_ms;
            timeout_ms = (diff > 1000) ? 1000 : (int)diff;
        }

        /* 5. Poll netlink socket and control socket */
        struct pollfd pfds[2];
        pfds[0].fd = g_nl_fd;
        pfds[0].events = POLLIN;
        int nfds = 1;

        if (g_ctl_fd >= 0) {
            pfds[1].fd = g_ctl_fd;
            pfds[1].events = POLLIN;
            nfds = 2;
        }

        int pr = poll(pfds, nfds, timeout_ms);

        if (pr < 0) {
            if (errno == EINTR) continue;
            log_msg(LOG_ERR, "poll() error: %s", strerror(errno));
            break;
        }

        if (pr > 0) {
            if (pfds[0].revents & POLLIN) {
                drain_messages(0);
            }
            if (nfds > 1 && (pfds[1].revents & POLLIN)) {
                handle_control_connection();
            }
        }
    }

    log_msg(LOG_INFO, "Shutting down Hi3861L Netlink Daemon (received signal)...");

    /* Mark stopped in status file */
    g_state.link_state = LINK_STATE_UNKNOWN;
    write_status_file();

    /* Clean up */
    remove_control_socket();

    if (g_nl_fd >= 0) {
        close(g_nl_fd);
        g_nl_fd = -1;
    }
    remove_pid_file();

    if (!g_cfg.foreground) {
        closelog();
    }

    log_msg(LOG_INFO, "Daemon exited cleanly.");
    return 0;
}
