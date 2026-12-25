/*
 * hi3861ctl.c  --  CLI Control Utility for hi3861d (Hi3861L Netlink Daemon)
 *
 * Communicates with the running hi3861d daemon over its UNIX domain control
 * socket (/var/run/hi3861d.sock or /tmp/hi3861d.sock) to dynamically update
 * Wi-Fi credentials, reload configuration, or query connection status
 * without stopping or restarting the daemon.
 */

#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <getopt.h>
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>

#define DEFAULT_SOCK_FILE   "/var/run/hi3861d.sock"
#define FALLBACK_SOCK_FILE  "/tmp/hi3861d.sock"

/* Where set-wifi persists credentials; S07hi3861d passes it to hi3861d -c. */
#ifndef WIFI_CONF_FILE
#define WIFI_CONF_FILE      "/home/cfg/wifi.conf"
#endif

#define SSID_FIELD_LEN      128
#define KEY_FIELD_LEN       128

static int connect_daemon(const char *sock_path)
{
    const char *paths[4];
    int n = 0;
    struct sockaddr_un sun;

    if (sock_path && sock_path[0]) {
        paths[n++] = sock_path;          /* explicit path: no fallbacks */
    } else {
        paths[n++] = DEFAULT_SOCK_FILE;
        paths[n++] = FALLBACK_SOCK_FILE;
    }

    int last_err = 0;
    for (int i = 0; i < n; i++) {
        int fd = socket(AF_UNIX, SOCK_STREAM, 0);
        if (fd < 0) { last_err = errno; continue; }

        memset(&sun, 0, sizeof(sun));
        sun.sun_family = AF_UNIX;
        strncpy(sun.sun_path, paths[i], sizeof(sun.sun_path) - 1);

        if (connect(fd, (struct sockaddr *)&sun, sizeof(sun)) == 0)
            return fd;

        last_err = errno;
        close(fd);
    }

    errno = last_err;   /* so main() can report the real reason */
    return -1;
}

/* Send cmd, print the daemon's reply. If first/first_len are given, the start
 * of the reply is also copied there (NUL terminated). */
static int send_command_resp(int fd, const char *cmd, char *first, size_t first_len)
{
    size_t len = strlen(cmd);
    if (write(fd, cmd, len) < 0) {
        fprintf(stderr, "Error sending command to daemon: %s\n", strerror(errno));
        return -1;
    }

    char buf[1024];
    ssize_t n;
    int got_response = 0;
    size_t first_used = 0;

    if (first && first_len) first[0] = '\0';

    while ((n = read(fd, buf, sizeof(buf) - 1)) > 0) {
        buf[n] = '\0';
        fputs(buf, stdout);
        got_response = 1;
        if (first && first_used + 1 < first_len) {
            size_t c = (size_t)n;
            if (c > first_len - 1 - first_used) c = first_len - 1 - first_used;
            memcpy(first + first_used, buf, c);
            first_used += c;
            first[first_used] = '\0';
        }
    }
    fflush(stdout);

    if (!got_response) {
        fprintf(stderr, "No response from daemon.\n");
        return -1;
    }
    return 0;
}

static int send_command(int fd, const char *cmd)
{
    return send_command_resp(fd, cmd, NULL, 0);
}

/* Can hi3861d's config parser read this value back unchanged? It strips
 * leading spaces/quotes and trailing spaces/quotes/CR/LF, and reads lines
 * of at most 255 bytes. */
static int conf_value_ok(const char *v)
{
    size_t l = strlen(v);
    if (strpbrk(v, "\r\n")) return 0;
    if (l == 0) return 1;
    if (v[0] == ' ' || v[0] == '"' || v[0] == '\t') return 0;
    if (v[l - 1] == ' ' || v[l - 1] == '"' || v[l - 1] == '\t') return 0;
    return 1;
}

/* Write ssid/key to path atomically (tmp file + fsync + rename). */
static int save_wifi_conf(const char *path, const char *ssid, const char *key)
{
    char tmp[256];
    int fd;
    FILE *fp;

    if (!conf_value_ok(ssid) || !conf_value_ok(key)) {
        fprintf(stderr, "Warning: SSID or passphrase starts/ends with a space, tab or quote;\n"
                        "         it cannot be stored in %s and was NOT saved.\n", path);
        return -1;
    }

    snprintf(tmp, sizeof(tmp), "%s.tmp", path);
    fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) {
        fprintf(stderr, "Warning: cannot create %s: %s (credentials NOT saved)\n",
                tmp, strerror(errno));
        return -1;
    }
    fp = fdopen(fd, "w");
    if (!fp) {
        close(fd);
        unlink(tmp);
        return -1;
    }
    fprintf(fp, "# written by hi3861ctl set-wifi; read by hi3861d -c at boot\n"
                "ssid=%s\npsk=%s\n", ssid, key);
    if (fflush(fp) != 0 || fsync(fd) != 0) {
        fprintf(stderr, "Warning: write to %s failed: %s (credentials NOT saved)\n",
                tmp, strerror(errno));
        fclose(fp);
        unlink(tmp);
        return -1;
    }
    fclose(fp);
    if (rename(tmp, path) != 0) {
        fprintf(stderr, "Warning: cannot rename %s to %s: %s (credentials NOT saved)\n",
                tmp, path, strerror(errno));
        unlink(tmp);
        return -1;
    }
    printf("Saved credentials to %s\n", path);
    return 0;
}

static int parse_config_file(const char *path, char *out_ssid, char *out_key)
{
    FILE *fp = fopen(path, "r");
    if (!fp) {
        fprintf(stderr, "Cannot open config file %s: %s\n", path, strerror(errno));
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

    if (out_ssid[0]) return 0;
    return -1;
}

static void print_usage(const char *progname)
{
    fprintf(stderr,
        "Usage: %s [options] <command> [arguments]\n\n"
        "Control utility for hi3861d.\n\n"
        "Commands:\n"
        "  set-wifi [-n] <ssid> [key] Push new Wi-Fi credentials into running daemon\n"
        "                             and save them to " WIFI_CONF_FILE "\n"
        "                             (used at next boot); -n / --no-save skips saving\n"
        "  load-config <file>         Extract credentials from file and apply them\n"
        "  reload                     Tell daemon to reload /etc/wpa_supplicant.conf\n"
        "  status                     Query link state, IP lease, RSSI, and statistics\n"
        "  ap-start <ssid>            Start the chip's open softAP (SSID 1..31 bytes)\n"
        "  ap-stop                    Stop the softAP (sends the disconnect command)\n"
        "  scan                       Scan for networks; prints wpa_cli scan_results format\n"
        "  ping                       Check if daemon is responding\n"
        "\nBattery / wake commands (see README):\n"
        "  bootinfo [refresh]         Chip boot info: wake reason, battery, chip firmware\n"
        "  keepalive <host> <port> <interval_s> [id]\n"
        "                             Give the chip its keepalive server (0x14 + 0x31)\n"
        "  server-get                 Read the server the chip stores (0x28)\n"
        "  server-set <host> <port>   Set the stored server (0x29)\n"
        "  online                     Tell the chip the device is online (0x2b)\n"
        "  pir-enable 0|1|3           PIR off / on (0x16)\n"
        "  pir-sens <sens> <pulse>    PIR sensitivity (0x15); stock: 20 1\n"
        "  alarm-interval <s>         Minimum seconds between PIR alarms (0x1a)\n"
        "  tamper 0|1                 Tamper alarm off / on (0x1d)\n"
        "  pir-config                 Read the chip's PIR config (0x64 -> 0x65)\n"
        "  standby <plan_diff_s>      Power the T31 off until a wake (0x03);\n"
        "                             battery build only\n\n"
        "Options:\n"
        "  -n, --no-save              set-wifi: do not write " WIFI_CONF_FILE "\n"
        "  -u, --socket <path>        Custom path to hi3861d control socket\n"
        "  -h, --help                 Display this help text\n",
        progname);
}

int main(int argc, char **argv)
{
    const char *sock_path = NULL;
    int no_save = 0;

    static const struct option long_options[] = {
        {"socket",  required_argument, NULL, 'u'},
        {"no-save", no_argument,       NULL, 'n'},
        {"help",    no_argument,       NULL, 'h'},
        {NULL, 0, NULL, 0}
    };

    /* "+": stop at the command, so SSIDs/keys starting with '-' are not
     * taken for options. set-wifi parses its own -n/--no-save/-- below. */
    int opt;
    while ((opt = getopt_long(argc, argv, "+u:nh", long_options, NULL)) != -1) {
        switch (opt) {
            case 'u':
                sock_path = optarg;
                break;
            case 'n':
                no_save = 1;
                break;
            case 'h':
                print_usage(argv[0]);
                return 0;
            default:
                print_usage(argv[0]);
                return 1;
        }
    }

    if (optind >= argc) {
        print_usage(argv[0]);
        return 1;
    }

    const char *action = argv[optind];

    int fd = connect_daemon(sock_path);
    if (fd < 0) {
        fprintf(stderr, "Error: Cannot connect to hi3861d control socket: %s\n"
                        "Is the daemon running? Check 'ps | grep hi3861d'.\n",
                strerror(errno));
        return 1;
    }

    char cmd_buf[512];
    int rc = 0;

    if (strcasecmp(action, "set-wifi") == 0) {
        int a = optind + 1;
        /* options directly after the command: -n / --no-save, "--" ends them */
        while (a < argc) {
            if (!strcmp(argv[a], "-n") || !strcmp(argv[a], "--no-save")) {
                no_save = 1;
                a++;
            } else if (!strcmp(argv[a], "--")) {
                a++;
                break;
            } else {
                break;
            }
        }
        if (a >= argc) {
            fprintf(stderr, "Error: 'set-wifi' requires at least an SSID.\n"
                            "Usage: %s set-wifi [-n|--no-save] [--] <ssid> [passphrase]\n", argv[0]);
            close(fd);
            return 1;
        }
        const char *ssid = argv[a];
        const char *key = (a + 1 < argc) ? argv[a + 1] : "";

        /* The daemon splits on the tab and cuts at CR/LF; the device fields are
         * 128 bytes incl. NUL. Refuse what would be silently mangled. */
        if (!ssid[0] || strpbrk(ssid, "\t\r\n") || strpbrk(key, "\r\n")) {
            fprintf(stderr, "Error: SSID must be non-empty and contain no tab/CR/LF; "
                            "passphrase must contain no CR/LF.\n");
            close(fd);
            return 1;
        }
        if (strlen(ssid) > SSID_FIELD_LEN - 1 || strlen(key) > KEY_FIELD_LEN - 1) {
            fprintf(stderr, "Error: SSID and passphrase are limited to %d bytes each.\n",
                    SSID_FIELD_LEN - 1);
            close(fd);
            return 1;
        }

        char resp[64];
        snprintf(cmd_buf, sizeof(cmd_buf), "SET_WIFI %s\t%s\n", ssid, key);
        rc = send_command_resp(fd, cmd_buf, resp, sizeof(resp));
        memset(cmd_buf, 0, sizeof(cmd_buf));

        if (rc == 0 && strncmp(resp, "OK", 2) != 0) {
            fprintf(stderr, "Daemon did not accept the credentials; not saved.\n");
            rc = -1;
        } else if (rc == 0 && !no_save) {
            if (save_wifi_conf(WIFI_CONF_FILE, ssid, key) != 0)
                rc = -1;   /* applied, but not persisted: report failure */
        }
    } else if (strcasecmp(action, "load-config") == 0) {
        if (optind + 1 >= argc) {
            fprintf(stderr, "Error: 'load-config' requires a path to a config file.\n");
            close(fd);
            return 1;
        }
        const char *cpath = argv[optind + 1];
        char ssid[SSID_FIELD_LEN], key[KEY_FIELD_LEN];
        if (parse_config_file(cpath, ssid, key) < 0) {
            fprintf(stderr, "Error: No valid SSID found in %s\n", cpath);
            close(fd);
            return 1;
        }
        snprintf(cmd_buf, sizeof(cmd_buf), "SET_WIFI %s\t%s\n", ssid, key);
        rc = send_command(fd, cmd_buf);
    } else if (strcasecmp(action, "reload") == 0) {
        rc = send_command(fd, "RELOAD\n");
    } else if (strcasecmp(action, "status") == 0) {
        rc = send_command(fd, "STATUS\n");
    } else if (strcasecmp(action, "ap-start") == 0) {
        if (optind + 1 >= argc || !argv[optind + 1][0] ||
            strlen(argv[optind + 1]) > 31 || strpbrk(argv[optind + 1], "\t\r\n")) {
            fprintf(stderr, "Error: 'ap-start' requires an SSID of 1..31 bytes.\n");
            close(fd);
            return 1;
        }
        snprintf(cmd_buf, sizeof(cmd_buf), "AP_START %s\n", argv[optind + 1]);
        rc = send_command(fd, cmd_buf);
    } else if (strcasecmp(action, "ap-stop") == 0) {
        rc = send_command(fd, "AP_STOP\n");
    } else if (strcasecmp(action, "scan") == 0) {
        rc = send_command(fd, "SCAN\n");
    } else if (strcasecmp(action, "ping") == 0) {
        rc = send_command(fd, "PING\n");
    } else {
        /* Battery / wake commands: name, control word, argument count. */
        static const struct { const char *name, *word; int min, max; } t[] = {
            { "bootinfo",       "BOOTINFO",       0, 1 },
            { "keepalive",      "KEEPALIVE",      3, 4 },
            { "server-get",     "SERVER_GET",     0, 0 },
            { "server-set",     "SERVER_SET",     2, 2 },
            { "online",         "ONLINE",         0, 0 },
            { "pir-enable",     "PIR_ENABLE",     1, 1 },
            { "pir-sens",       "PIR_SENS",       2, 2 },
            { "alarm-interval", "ALARM_INTERVAL", 1, 1 },
            { "tamper",         "TAMPER",         1, 1 },
            { "pir-config",     "PIR_CONFIG",     0, 0 },
            { "standby",        "STANDBY",        1, 1 },
        };
        int nargs = argc - optind - 1;
        size_t i;
        for (i = 0; i < sizeof(t) / sizeof(t[0]); i++)
            if (strcasecmp(action, t[i].name) == 0) break;
        if (i == sizeof(t) / sizeof(t[0])) {
            fprintf(stderr, "Unknown command: %s\n", action);
            print_usage(argv[0]);
            close(fd);
            return 1;
        }
        if (nargs < t[i].min || nargs > t[i].max) {
            fprintf(stderr, "Error: '%s' takes %d..%d argument(s); see -h.\n",
                    t[i].name, t[i].min, t[i].max);
            close(fd);
            return 1;
        }
        size_t o = (size_t)snprintf(cmd_buf, sizeof(cmd_buf), "%s", t[i].word);
        for (int a = optind + 1; a < argc; a++) {
            if (strpbrk(argv[a], " \t\r\n")) {
                fprintf(stderr, "Error: arguments may not contain spaces.\n");
                close(fd);
                return 1;
            }
            o += (size_t)snprintf(cmd_buf + o, sizeof(cmd_buf) - o, " %s", argv[a]);
            if (o >= sizeof(cmd_buf) - 2) break;
        }
        snprintf(cmd_buf + o, sizeof(cmd_buf) - o, "\n");
        rc = send_command(fd, cmd_buf);
    }

    close(fd);
    return (rc == 0) ? 0 : 1;
}
