/* Pure C11 binary drop-in compatibility probe.
 *
 * Compile against the reference installation and run the same binary against
 * both libraries across the full 10-stage SRT lifecycle.
 */
#if !defined(_WIN32)
#define _DEFAULT_SOURCE
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/socket.h>
#include <unistd.h>
#else
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#endif

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <srt/srt.h>
#include <srt/version.h>

/* Frozen ABI 0.5 struct layout invariants. */
_Static_assert(sizeof(SRT_TRACEBSTATS) == 496, "SRT_TRACEBSTATS ABI size");
_Static_assert(offsetof(SRT_TRACEBSTATS, byteSentTotal) == 80,
    "SRT_TRACEBSTATS byteSentTotal offset");
_Static_assert(offsetof(SRT_TRACEBSTATS, pktFlightSize) == 320,
    "SRT_TRACEBSTATS pktFlightSize offset");
_Static_assert(offsetof(SRT_TRACEBSTATS, byteAvailRcvBuf) == 348,
    "SRT_TRACEBSTATS byteAvailRcvBuf offset");
_Static_assert(sizeof(SRT_MSGCTRL) == 48, "SRT_MSGCTRL ABI size");
_Static_assert(sizeof(SRT_EPOLL_EVENT) == 8, "SRT_EPOLL_EVENT ABI size");
_Static_assert(sizeof(SRT_SOCKGROUPDATA) == 160, "SRT_SOCKGROUPDATA ABI size");
_Static_assert(
    sizeof(SRT_SOCKGROUPCONFIG) == 288, "SRT_SOCKGROUPCONFIG ABI size");

static void sleep_ms(unsigned ms)
{
#if defined(_WIN32)
    Sleep((DWORD)ms);
#else
    usleep(ms * 1000u);
#endif
}

typedef struct {
    SRTSOCKET listener;
    int expected_cycles;
    int cycles_ok;
    int total_pkts_recv;
    char observed_streamid[256];
} UnicastListenerCtx;

typedef struct {
    SRTSOCKET listener;
    int ok;
    int pkts_recv;
} GroupListenerCtx;

#if defined(_WIN32)
static DWORD WINAPI unicast_listener_thread(LPVOID arg)
#else
static void* unicast_listener_thread(void* arg)
#endif
{
    UnicastListenerCtx* ctx = (UnicastListenerCtx*)arg;
    int eid = srt_epoll_create();
    int ev = SRT_EPOLL_IN | SRT_EPOLL_ERR;
    srt_epoll_add_usock(eid, ctx->listener, &ev);

    for (int c = 0; c < ctx->expected_cycles; ++c) {
        SRT_EPOLL_EVENT ready[2];
        int nr = srt_epoll_uwait(eid, ready, 2, 5000);
        if (nr <= 0) {
            break;
        }
        struct sockaddr_in peer;
        int plen = (int)sizeof(peer);
        SRTSOCKET acc =
            srt_accept(ctx->listener, (struct sockaddr*)&peer, &plen);
        if (acc == SRT_INVALID_SOCK) {
            break;
        }

        int sidlen = (int)sizeof(ctx->observed_streamid) - 1;
        memset(ctx->observed_streamid, 0, sizeof(ctx->observed_streamid));
        srt_getsockflag(acc, SRTO_STREAMID, ctx->observed_streamid, &sidlen);

        int rto = 1000;
        srt_setsockflag(acc, SRTO_RCVTIMEO, &rto, (int)sizeof(rto));
        int aeid = srt_epoll_create();
        int aev = SRT_EPOLL_IN | SRT_EPOLL_ERR;
        srt_epoll_add_usock(aeid, acc, &aev);

        char buf[1500];
        int got = 0;
        while (got < 20) {
            SRT_EPOLL_EVENT aready[2];
            int anr = srt_epoll_uwait(aeid, aready, 2, 2000);
            if (anr <= 0) {
                break;
            }
            int n = srt_recvmsg2(acc, buf, (int)sizeof(buf), NULL);
            if (n != 1316
                || (unsigned char)buf[0] != (unsigned char)(0x47 + got)) {
                break;
            }
            got++;
            ctx->total_pkts_recv++;
        }
        srt_epoll_release(aeid);
        srt_close(acc);
        if (got == 20) {
            ctx->cycles_ok++;
        }
    }

    srt_epoll_release(eid);
#if defined(_WIN32)
    return 0;
#else
    return NULL;
#endif
}

#if defined(_WIN32)
static DWORD WINAPI group_listener_thread(LPVOID arg)
#else
static void* group_listener_thread(void* arg)
#endif
{
    GroupListenerCtx* ctx = (GroupListenerCtx*)arg;
    SRTSOCKET mirror = srt_accept_bond(&ctx->listener, 1, 5000);
    if (mirror == SRT_INVALID_SOCK) {
#if defined(_WIN32)
        return 0;
#else
        return NULL;
#endif
    }
    int rto = 1500;
    srt_setsockflag(mirror, SRTO_RCVTIMEO, &rto, (int)sizeof(rto));
    char buf[1500];
    int got = 0;
    for (int i = 0; i < 8; ++i) {
        int n = srt_recvmsg(mirror, buf, (int)sizeof(buf));
        if (n != 512 || (unsigned char)buf[0] != (unsigned char)(0x60 + i)) {
            break;
        }
        got++;
    }
    ctx->pkts_recv = got;
    ctx->ok = (got == 8) ? 1 : 0;
    srt_close(mirror);
#if defined(_WIN32)
    return 0;
#else
    return NULL;
#endif
}

static void get_loaded_library_path(char* out, size_t cap)
{
    if (cap == 0) {
        return;
    }
    out[0] = '\0';
#if defined(_WIN32)
    HMODULE mod = NULL;
    if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS
                | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
            (LPCSTR)&srt_getversion, &mod)) {
        GetModuleFileNameA(mod, out, (DWORD)cap);
    }
#else
    Dl_info dli;
    memset(&dli, 0, sizeof(dli));
    /* Prefer RTLD_NEXT so Linux ELF PIE/PLT stubs resolve directly to the
     * loaded librobotweax-srt shared object rather than the executable. */
    const void* sym = dlsym(RTLD_NEXT, "srt_getversion");
    if (sym == NULL) {
        sym = (const void*)&srt_getversion;
    }
    if (dladdr(sym, &dli) != 0 && dli.dli_fname != NULL) {
        snprintf(out, cap, "%s", dli.dli_fname);
    }
#endif
    if (out[0] == '\0') {
        snprintf(out, cap, "unknown");
    }
}

static void print_json_escaped(const char* s)
{
    putchar('"');
    for (; *s != '\0'; ++s) {
        if (*s == '\\' || *s == '"') {
            putchar('\\');
        }
        putchar(*s);
    }
    putchar('"');
}

static int authentication_defaults(SRTSOCKET sock)
{
    const SRT_SOCKOPT options[] = {SRTO_CRYPTOMODE,
        SRTO_ROBOTWEAX_PEERAUTH_POLICY, SRTO_ROBOTWEAX_PEERAUTH_MODE};
    for (size_t i = 0; i < sizeof(options) / sizeof(options[0]); ++i) {
        int32_t value = -1;
        int len = (int)sizeof(value);
        if (srt_getsockflag(sock, options[i], &value, &len) != 0
            || len != (int)sizeof(value) || value != 0)
            return 0;
    }
#ifdef ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_OFF
    int32_t suite = -1;
    int len = (int)sizeof(suite);
    if (srt_getsockflag(sock, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE, &suite, &len)
        != 0)
        return srt_getlasterror(NULL) == SRT_EINVOP;
    return len == (int)sizeof(suite)
        && suite == ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_OFF;
#else
    return 1;
#endif
}

int main(void)
{
    const char* pass = "abi-dropin-v050-lifecycle-pass";
    const char* sid = "#!::r=abi_v050/dropin,m=publish";

    /* Stage 1: startup */
    int rc = srt_startup();

    /* Stage 2: version & backend queries */
    uint32_t ver = srt_getversion();
    char loaded_lib[1024];
    get_loaded_library_path(loaded_lib, sizeof(loaded_lib));

    SRTSOCKET probe = srt_create_socket();
    int32_t runtime_rw_version = 0;
    int32_t crypto_backend = 0;
    int defaults_ok = 0;
    if (probe != SRT_INVALID_SOCK) {
        defaults_ok = authentication_defaults(probe);
        int vlen = (int)sizeof(runtime_rw_version);
        srt_getsockflag(
            probe, SRTO_ROBOTWEAX_VERSION, &runtime_rw_version, &vlen);
        int blen = (int)sizeof(crypto_backend);
        srt_getsockflag(
            probe, SRTO_ROBOTWEAX_CRYPTO_BACKEND, &crypto_backend, &blen);
        srt_close(probe);
    }

    /* Stage 3-7: encrypted unicast listener + 2 connect/reconnect cycles +
     * epoll + streamid + bstats */
    SRTSOCKET lsn = srt_create_socket();
    int yes = 1;
    int lat = 80;
    int pbk = 16;
    int cto = 3000;
    int unicast_setup_ok = 0;
    struct sockaddr_in lsa;
    memset(&lsa, 0, sizeof(lsa));
    lsa.sin_family = AF_INET;
    lsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    lsa.sin_port = 0;

    if (lsn != SRT_INVALID_SOCK) {
        srt_setsockflag(lsn, SRTO_RCVSYN, &yes, (int)sizeof(yes));
        srt_setsockflag(lsn, SRTO_LATENCY, &lat, (int)sizeof(lat));
        srt_setsockflag(lsn, SRTO_CONNTIMEO, &cto, (int)sizeof(cto));
        srt_setsockflag(lsn, SRTO_PASSPHRASE, pass, (int)strlen(pass));
        srt_setsockflag(lsn, SRTO_PBKEYLEN, &pbk, (int)sizeof(pbk));
        int lsa_len = (int)sizeof(lsa);
        if (srt_bind(lsn, (struct sockaddr*)&lsa, lsa_len) == 0
            && srt_getsockname(lsn, (struct sockaddr*)&lsa, &lsa_len) == 0
            && srt_listen(lsn, 4) == 0) {
            unicast_setup_ok = 1;
        }
    }

    UnicastListenerCtx uctx;
    memset(&uctx, 0, sizeof(uctx));
    uctx.listener = lsn;
    uctx.expected_cycles = 2;

    int caller_cycles_ok = 0;
    int64_t total_sent_stats = 0;
    int km_state_last = -1;

    if (unicast_setup_ok) {
#if defined(_WIN32)
        HANDLE uth =
            CreateThread(NULL, 0, unicast_listener_thread, &uctx, 0, NULL);
#else
        pthread_t uth;
        pthread_create(&uth, NULL, unicast_listener_thread, &uctx);
#endif
        for (int c = 0; c < 2; ++c) {
            SRTSOCKET s = srt_create_socket();
            if (s == SRT_INVALID_SOCK) {
                break;
            }
            int sto = 1000;
            srt_setsockflag(s, SRTO_LATENCY, &lat, (int)sizeof(lat));
            srt_setsockflag(s, SRTO_CONNTIMEO, &cto, (int)sizeof(cto));
            srt_setsockflag(s, SRTO_SNDTIMEO, &sto, (int)sizeof(sto));
            srt_setsockflag(s, SRTO_STREAMID, sid, (int)strlen(sid));
            srt_setsockflag(s, SRTO_PASSPHRASE, pass, (int)strlen(pass));
            srt_setsockflag(s, SRTO_PBKEYLEN, &pbk, (int)sizeof(pbk));

            if (srt_connect(s, (struct sockaddr*)&lsa, (int)sizeof(lsa))
                == SRT_ERROR) {
                srt_close(s);
                break;
            }
            int klen = (int)sizeof(km_state_last);
            srt_getsockflag(s, SRTO_KMSTATE, &km_state_last, &klen);

            char payload[1316];
            memset(payload, 0x47, sizeof(payload));
            int sent = 0;
            for (int i = 0; i < 20; ++i) {
                payload[0] = (char)(0x47 + i);
                if (srt_sendmsg2(s, payload, (int)sizeof(payload), NULL)
                    == (int)sizeof(payload)) {
                    sent++;
                }
                sleep_ms(4);
            }
            sleep_ms(160);
            SRT_TRACEBSTATS st;
            memset(&st, 0, sizeof(st));
            if (srt_bstats(s, &st, 0) == 0) {
                total_sent_stats += st.pktSentTotal;
            }
            srt_close(s);
            if (sent == 20) {
                caller_cycles_ok++;
            }
            sleep_ms(50);
        }
        if (caller_cycles_ok < 2) {
            srt_close(lsn);
            lsn = SRT_INVALID_SOCK;
        }
#if defined(_WIN32)
        WaitForSingleObject(uth, INFINITE);
        CloseHandle(uth);
#else
        pthread_join(uth, NULL);
#endif
    }
    if (lsn != SRT_INVALID_SOCK) {
        srt_close(lsn);
    }

    /* Stage 8: Broadcast connection group lifecycle */
    int group_ok = 0;
    int group_connect_rc = -2;
    int group_gd_rc = -2;
    size_t group_gcount = 0;
    int group_sent = 0;
    int group_recv = 0;
    SRTSOCKET glsn = srt_create_socket();
    struct sockaddr_in gsa;
    memset(&gsa, 0, sizeof(gsa));
    gsa.sin_family = AF_INET;
    gsa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    gsa.sin_port = 0;
    if (glsn != SRT_INVALID_SOCK) {
        int gconn = 1;
        int gsa_len = (int)sizeof(gsa);
        srt_setsockflag(glsn, SRTO_GROUPCONNECT, &gconn, (int)sizeof(gconn));
        srt_setsockflag(glsn, SRTO_CONNTIMEO, &cto, (int)sizeof(cto));
        srt_setsockflag(glsn, SRTO_LATENCY, &lat, (int)sizeof(lat));
        if (srt_bind(glsn, (struct sockaddr*)&gsa, gsa_len) == 0
            && srt_getsockname(glsn, (struct sockaddr*)&gsa, &gsa_len) == 0
            && srt_listen(glsn, 4) == 0) {
            GroupListenerCtx gctx;
            memset(&gctx, 0, sizeof(gctx));
            gctx.listener = glsn;
#if defined(_WIN32)
            HANDLE gth =
                CreateThread(NULL, 0, group_listener_thread, &gctx, 0, NULL);
#else
            pthread_t gth;
            pthread_create(&gth, NULL, group_listener_thread, &gctx);
#endif
            SRTSOCKET grp = srt_create_group(SRT_GTYPE_BROADCAST);
            if (grp != SRT_INVALID_SOCK) {
                srt_setsockflag(grp, SRTO_CONNTIMEO, &cto, (int)sizeof(cto));
                srt_setsockflag(grp, SRTO_LATENCY, &lat, (int)sizeof(lat));
                SRT_SOCKGROUPCONFIG ep = srt_prepare_endpoint(
                    NULL, (struct sockaddr*)&gsa, (int)sizeof(gsa));
                group_connect_rc = srt_connect_group(grp, &ep, 1);
                if (group_connect_rc != SRT_ERROR) {
                    SRT_SOCKGROUPDATA gdata[4];
                    size_t gcount = 4;
                    group_gd_rc = srt_group_data(grp, gdata, &gcount);
                    group_gcount = gcount;
                    char gmsg[512];
                    memset(gmsg, 0x60, sizeof(gmsg));
                    for (int i = 0; i < 8; ++i) {
                        gmsg[0] = (char)(0x60 + i);
                        if (srt_sendmsg2(grp, gmsg, (int)sizeof(gmsg), NULL)
                            == (int)sizeof(gmsg)) {
                            group_sent++;
                        }
                        sleep_ms(4);
                    }
                    sleep_ms(160);
                    if (group_gd_rc == 1 && group_gcount == 1
                        && group_sent == 8) {
                        group_ok = 1;
                    }
                }
                srt_close(grp);
            }
            if (!group_ok) {
                srt_close(glsn);
                glsn = SRT_INVALID_SOCK;
            }
#if defined(_WIN32)
            WaitForSingleObject(gth, INFINITE);
            CloseHandle(gth);
#else
            pthread_join(gth, NULL);
#endif
            group_recv = gctx.pkts_recv;
            if (!gctx.ok) {
                group_ok = 0;
            }
        }
        if (glsn != SRT_INVALID_SOCK) {
            srt_close(glsn);
        }
    }

    /* Stage 9-10: cleanup */
    int cleanup_rc = srt_cleanup();

    int ok = (rc == 0 && cleanup_rc == 0 && ver == 0x010507u && defaults_ok
        && runtime_rw_version >= 0x000500 && crypto_backend > 0
        && caller_cycles_ok == 2 && uctx.cycles_ok == 2
        && uctx.total_pkts_recv == 40
        && strcmp(uctx.observed_streamid, sid) == 0
        && km_state_last == SRT_KM_S_SECURED && total_sent_stats >= 40
        && group_ok == 1);

    printf("{\n");
    printf("  \"startup_rc\": %d,\n", rc);
    printf(
        "  \"compiled_rw_version\": \"%s\",\n", ROBOTWEAX_SRT_VERSION_STRING);
    printf("  \"runtime_rw_version_hex\": \"0x%06x\",\n",
        (unsigned)runtime_rw_version);
    printf("  \"crypto_backend\": %d,\n", (int)crypto_backend);
    printf("  \"authentication_defaults_ok\": %s,\n",
        defaults_ok ? "true" : "false");
    printf("  \"loaded_shared_lib\": ");
    print_json_escaped(loaded_lib);
    printf(",\n");
    printf("  \"srt_getversion_hex\": \"0x%06x\",\n", (unsigned)ver);
    printf("  \"srt_getversion_match_157\": %s,\n",
        (ver == 0x010507u) ? "true" : "false");
    printf("  \"sizeof_SRT_TRACEBSTATS\": %zu,\n", sizeof(SRT_TRACEBSTATS));
    printf("  \"offsetof_byteSentTotal\": %zu,\n",
        offsetof(SRT_TRACEBSTATS, byteSentTotal));
    printf("  \"offsetof_pktFlightSize\": %zu,\n",
        offsetof(SRT_TRACEBSTATS, pktFlightSize));
    printf("  \"offsetof_byteAvailRcvBuf\": %zu,\n",
        offsetof(SRT_TRACEBSTATS, byteAvailRcvBuf));
    printf("  \"sizeof_SRT_MSGCTRL\": %zu,\n", sizeof(SRT_MSGCTRL));
    printf("  \"sizeof_SRT_EPOLL_EVENT\": %zu,\n", sizeof(SRT_EPOLL_EVENT));
    printf("  \"sizeof_SRT_SOCKGROUPDATA\": %zu,\n", sizeof(SRT_SOCKGROUPDATA));
    printf("  \"sizeof_SRT_SOCKGROUPCONFIG\": %zu,\n",
        sizeof(SRT_SOCKGROUPCONFIG));
    printf("  \"caller_cycles_ok\": %d,\n", caller_cycles_ok);
    printf("  \"listener_cycles_ok\": %d,\n", uctx.cycles_ok);
    printf("  \"listener_total_pkts_recv\": %d,\n", uctx.total_pkts_recv);
    printf("  \"streamid_match\": %s,\n",
        (strcmp(uctx.observed_streamid, sid) == 0) ? "true" : "false");
    printf("  \"km_state_secured\": %s,\n",
        (km_state_last == SRT_KM_S_SECURED) ? "true" : "false");
    printf("  \"bstats_pkt_sent_total\": %lld,\n", (long long)total_sent_stats);
    printf("  \"group_connect_rc\": %d,\n", group_connect_rc);
    printf("  \"group_gd_rc\": %d,\n", group_gd_rc);
    printf("  \"group_member_count\": %zu,\n", group_gcount);
    printf("  \"group_sent\": %d,\n", group_sent);
    printf("  \"group_recv\": %d,\n", group_recv);
    printf("  \"group_lifecycle_ok\": %s,\n", group_ok ? "true" : "false");
    printf("  \"cleanup_rc\": %d,\n", cleanup_rc);
    printf("  \"overall_pass\": %s\n", ok ? "true" : "false");
    printf("}\n");
    return ok ? 0 : 1;
}
