#include <srt/srt.h>

#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* These two names belong to this project's fault-injection tests and must
 * stay out of the installed header. Declaring them here fails to compile if
 * the header declares them again. */
enum {
    SRTO_ROBOTWEAX_PEERAUTH_TEST_M1_FLAGS = 0,
    SRTO_ROBOTWEAX_PEERAUTH_TEST_PROOF_KEY = 0
};

_Static_assert(SRTO_ROBOTWEAX_IDENTITY_ADVERTISEMENT == 0x0100000a,
    "identity policy option");
_Static_assert(SRTO_ROBOTWEAX_SHARED_HANDSHAKE_KEY == 0x01000022,
    "shared handshake key option id");
_Static_assert(
    SRTO_ROBOTWEAX_PEER_IDENTITY == 0x0100000b, "peer identity option");
_Static_assert(
    sizeof(ROBOTWEAX_SRT_PEER_IDENTITY_V1) == 132, "peer identity ABI size");
_Static_assert(offsetof(ROBOTWEAX_SRT_PEER_IDENTITY_V1, name) == 16,
    "peer identity name offset");
_Static_assert(offsetof(ROBOTWEAX_SRT_PEER_IDENTITY_V1, release) == 49,
    "peer identity release offset");
_Static_assert(offsetof(ROBOTWEAX_SRT_PEER_IDENTITY_V1, reserved) == 116,
    "peer identity reserved offset");
_Static_assert(SRTO_ROBOTWEAX_PEER_HANDSHAKE == 0x01000009,
    "peer handshake option value is ABI");
_Static_assert(sizeof(ROBOTWEAX_SRT_PEER_HANDSHAKE_V1) == 24,
    "peer handshake snapshot ABI size");
_Static_assert(offsetof(ROBOTWEAX_SRT_PEER_HANDSHAKE_V1, flags) == 12,
    "peer handshake flags offset");
_Static_assert(
    offsetof(ROBOTWEAX_SRT_PEER_HANDSHAKE_V1, sender_delay_milliseconds) == 20,
    "peer handshake sender delay offset");
_Static_assert(sizeof(SRTSOCKET) == sizeof(int32_t), "SRTSOCKET must be 32-bit");
_Static_assert(SRTS_INIT == 1, "socket-state values are ABI");
_Static_assert(SRTO_REUSEADDR == 15, "reuse option value is ABI");
_Static_assert(SRTO_MAXBW == 16, "option values are ABI");
_Static_assert(MJ_UNKNOWN == -1, "major error values are ABI");
_Static_assert(MJ_SETUP == 1, "major error values are ABI");
_Static_assert(MJ_PEERERROR == 7, "major error values are ABI");
_Static_assert(MN_NONE == 0, "minor error values are ABI");
_Static_assert(MN_INVALMSGAPI == 9, "minor error values are ABI");
_Static_assert(MN_BUSYPORT == 15, "minor error values are ABI");
_Static_assert(MN_CONGESTION == 4, "minor error aliases are ABI");
_Static_assert(SRT_EINVSOCK == 5004, "error values are ABI");
_Static_assert(SRT_KM_S_BADCRYPTOMODE == 5, "key-state values are ABI");
_Static_assert(SRT_KM_S_E_SIZE == 6, "key-state enum bound is ABI");
_Static_assert(offsetof(SRT_MSGCTRL, srctime) == 16, "message control layout");
_Static_assert(SRT_EPOLL_OUT == 0x4, "epoll values are ABI");
_Static_assert(SRT_REJ_TIMEOUT == 16, "rejection values are ABI");
_Static_assert(SRT_REJC_PREDEFINED == 1000, "rejection categories are ABI");
_Static_assert(LOG_CRIT == 2, "logging levels use syslog values");
_Static_assert(LOG_DEBUG == 7, "logging levels use syslog values");
_Static_assert(SRT_LOGF_DISABLE_EOL == 8, "logging flags are ABI");
_Static_assert(SRT_LOGFA_API_CTRL == 11, "logging areas are ABI");
_Static_assert(SRT_LOGFA_EPOLL_API == 46, "logging areas are ABI");
_Static_assert(SRT_LOGFA_LASTNONE == 63, "logging area bound is ABI");
_Static_assert(sizeof(SRT_EPOLL_EVENT) == 8, "epoll event layout");
_Static_assert(
    offsetof(SRT_EPOLL_EVENT, events) == 4, "epoll event member layout");
_Static_assert(
    sizeof(ROBOTWEAX_SRT_STANDBY_RTTDATA_V1) == 48, "standby RTT ABI size");
_Static_assert(
    offsetof(ROBOTWEAX_SRT_STANDBY_RTTDATA_V1, rtt_microseconds) == 16,
    "standby RTT offset");
_Static_assert(sizeof(ROBOTWEAX_SRT_RTTDATA_V1) == 48, "RTT metadata ABI size");
_Static_assert(
    offsetof(ROBOTWEAX_SRT_RTTDATA_V1, local_ackack_age_microseconds) == 24,
    "RTT metadata age offset");
_Static_assert(
    sizeof(ROBOTWEAX_SRT_GROUP_SEND_STATE_V1) == 80, "group sender ABI size");
_Static_assert(
    offsetof(ROBOTWEAX_SRT_GROUP_SEND_STATE_V1, authority_revision) == 48,
    "group sender revision offset");
_Static_assert(sizeof(SRT_TRACEBSTATS) == 496, "statistics ABI size");
_Static_assert(
    offsetof(SRT_TRACEBSTATS, byteSentTotal) == 80,
    "statistics total-byte offset");
_Static_assert(
    offsetof(SRT_TRACEBSTATS, usPktSndPeriod) == 304,
    "statistics instantaneous offset");
_Static_assert(
    offsetof(SRT_TRACEBSTATS, pktSentUniqueTotal) == 432,
    "statistics unique-packet offset");
_Static_assert(SRT_GTYPE_UNDEFINED == 0, "group type values are ABI");
_Static_assert(SRT_GTYPE_BROADCAST == 1, "group type values are ABI");
_Static_assert(SRT_GTYPE_BACKUP == 2, "group type values are ABI");
_Static_assert(SRT_GTYPE_E_END == 3, "group type values are ABI");
_Static_assert(SRT_GST_PENDING == 0, "member status values are ABI");
_Static_assert(SRT_GST_BROKEN == 3, "member status values are ABI");
_Static_assert(sizeof(SRT_SOCKGROUPDATA) == 160,
    "group data ABI size");
_Static_assert(offsetof(SRT_SOCKGROUPDATA, peeraddr) == 8,
    "group data peer offset");
_Static_assert(offsetof(SRT_SOCKGROUPDATA, weight) == 140,
    "group data weight offset");
_Static_assert(offsetof(SRT_SOCKGROUPDATA, token) == 152,
    "group data token offset");
_Static_assert(sizeof(SRT_SOCKGROUPCONFIG) == 288,
    "group endpoint ABI size");
_Static_assert(offsetof(SRT_SOCKGROUPCONFIG, srcaddr) == 8,
    "group endpoint source offset");
_Static_assert(offsetof(SRT_SOCKGROUPCONFIG, peeraddr) == 136,
    "group endpoint peer offset");
_Static_assert(offsetof(SRT_SOCKGROUPCONFIG, config) == 272,
    "group endpoint config offset");
_Static_assert(offsetof(SRT_SOCKGROUPCONFIG, token) == 284,
    "group endpoint token offset");
_Static_assert(SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY == 0x01000031,
    "transport telemetry option value is ABI");
_Static_assert(SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP == 0x01000032,
    "maxbw include ip/udp option value is ABI");
_Static_assert(SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE == 0x01000033,
    "peerauth v2 suite option value is ABI");
_Static_assert(SRTO_ROBOTWEAX_PEERAUTH_V2_CREDENTIALS == 0x01000034,
    "peerauth v2 credentials option value is ABI");
_Static_assert(SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED == 0x01000035,
    "peerauth v2 trusted option value is ABI");
_Static_assert(SRTO_ROBOTWEAX_PEERAUTH_V2_DIRECTION == 0x01000036,
    "peerauth v2 direction option value is ABI");
_Static_assert(SRTO_ROBOTWEAX_PEERAUTH_V2_IPV6_PREFIX_BITS == 0x01000037,
    "peerauth v2 ipv6 prefix bits option value is ABI");
_Static_assert(SRTO_ROBOTWEAX_PEERAUTH_V2_ALLOW_SELF_KEY == 0x01000038,
    "peerauth v2 allow self key option value is ABI");
_Static_assert(SRTO_ROBOTWEAX_PEERAUTH_V2_PEER_KEY_ID == 0x01000039,
    "peerauth v2 peer key id option value is ABI");
_Static_assert(
    SRTO_ROBOTWEAX_EXPORTER == 0x0100003a, "exporter option value is ABI");
_Static_assert(sizeof(ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1) == 72,
    "transport telemetry ABI size");
_Static_assert(offsetof(ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1, elapsed_us) == 16,
    "transport telemetry elapsed_us offset");
_Static_assert(
    offsetof(ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1, wire_bytes_sent) == 24,
    "transport telemetry wire_bytes_sent offset");
_Static_assert(offsetof(ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1,
                   maxrexmitbw_throttled_packets)
        == 32,
    "transport telemetry maxrexmitbw_throttled_packets offset");
_Static_assert(
    offsetof(ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1, maxrexmitbw_deferred_bytes)
        == 40,
    "transport telemetry maxrexmitbw_deferred_bytes offset");
_Static_assert(
    offsetof(ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1, pacer_late_wake_resets)
        == 48,
    "transport telemetry pacer_late_wake_resets offset");
_Static_assert(offsetof(ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1,
                   group_aggregate_wire_bytes_sent)
        == 56,
    "transport telemetry group_aggregate_wire_bytes_sent offset");
_Static_assert(offsetof(ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1,
                   group_aggregate_mbps_send_rate)
        == 64,
    "transport telemetry group_aggregate_mbps_send_rate offset");

static int accept_listener_connection(
    void* opaque,
    SRTSOCKET socket,
    int handshake_version,
    const struct sockaddr* peer_address,
    const char* stream_id)
{
    (void)opaque;
    (void)socket;
    (void)handshake_version;
    (void)peer_address;
    (void)stream_id;
    return 0;
}

static void observe_connect_result(
    void* opaque,
    SRTSOCKET socket,
    int error_code,
    const struct sockaddr* peer_address,
    int token)
{
    (void)opaque;
    (void)socket;
    (void)error_code;
    (void)peer_address;
    (void)token;
}

static void observe_log(
    void* opaque,
    int level,
    const char* file,
    int line,
    const char* area,
    const char* message)
{
    (void)opaque;
    (void)level;
    (void)file;
    (void)line;
    (void)area;
    (void)message;
}

int main(void)
{
#if defined(_WIN32)
    if (SYSSOCKET_INVALID != INVALID_SOCKET) {
#else
    if (SYSSOCKET_INVALID != -1) {
#endif
        return 1;
    }
    enum CodeMajor major_error = MJ_SUCCESS;
    enum CodeMinor minor_error = MN_NONE;
    srt_listen_callback_fn* callback = accept_listener_connection;
    srt_connect_callback_fn* connect_callback = observe_connect_result;
    SRT_LOG_HANDLER_FN* log_handler = observe_log;
    int (*connect_debug_fn)(SRTSOCKET, const struct sockaddr*, int, int) =
        srt_connect_debug;
    int (*connect_bind_fn)(SRTSOCKET, const struct sockaddr*,
        const struct sockaddr*, int) = srt_connect_bind;
    (void)&srt_listen;
    (void)major_error;
    (void)minor_error;
    (void)&srt_listen_callback;
    (void)callback;
    (void)&srt_connect_callback;
    (void)connect_callback;
    (void)&srt_connect_debug;
    (void)&srt_connect_bind;
    (void)connect_debug_fn;
    (void)connect_bind_fn;
    (void)log_handler;
    (void)&srt_bind_acquire;
    (void)&srt_bind_peerof;
    (void)&srt_accept;
    (void)&srt_accept_bond;
    (void)&srt_connect;
    (void)&srt_rendezvous;
    (void)&srt_getpeername;
    (void)&srt_send;
    (void)&srt_sendmsg;
    (void)&srt_sendmsg2;
    (void)&srt_recv;
    (void)&srt_recvmsg;
    (void)&srt_recvmsg2;
    (void)&srt_sendfile;
    (void)&srt_recvfile;
    (void)&srt_bstats;
    (void)&srt_bistats;
    (void)&srt_getsndbuffer;
    (void)&srt_epoll_create;
    (void)&srt_epoll_clear_usocks;
    (void)&srt_epoll_add_usock;
    (void)&srt_epoll_add_ssock;
    (void)&srt_epoll_remove_usock;
    (void)&srt_epoll_remove_ssock;
    (void)&srt_epoll_update_usock;
    (void)&srt_epoll_update_ssock;
    (void)&srt_epoll_wait;
    (void)&srt_epoll_uwait;
    (void)&srt_epoll_set;
    (void)&srt_epoll_release;
    (void)&srt_getrejectreason;
    (void)&srt_setrejectreason;
    (void)&srt_rejectreason_str;
    (void)&srt_rejectreason_msg;
    (void)&srt_create_group;
    (void)&srt_groupof;
    (void)&srt_group_data;
    (void)&srt_create_config;
    (void)&srt_delete_config;
    (void)&srt_config_add;
    (void)&srt_prepare_endpoint;
    (void)&srt_connect_group;
    int (*connect_group_acquire_fn)(SRTSOCKET, SRT_SOCKGROUPCONFIG*, UDPSOCKET*,
        int) = robotweax_srt_connect_group_acquire;
    (void)connect_group_acquire_fn;
    (void)&robotweax_srt_standby_rtt_data_v1;
    (void)&srt_connection_time;
    (void)&srt_setloglevel;
    (void)&srt_addlogfa;
    (void)&srt_dellogfa;
    (void)&srt_resetlogfa;
    (void)&srt_setloghandler;
    (void)&srt_setlogflags;

    if (srt_startup() != 0)
        return 1;

    SRTSOCKET socket = srt_create_socket();
    if (socket == SRT_INVALID_SOCK || srt_getsockstate(socket) != SRTS_INIT)
        return 2;

    ROBOTWEAX_SRT_PEER_HANDSHAKE_V1 incoming;
    int incoming_size = (int)sizeof incoming;
    if (srt_getsockflag(
            socket, SRTO_ROBOTWEAX_PEER_HANDSHAKE, &incoming, &incoming_size)
            != 0
        || incoming_size != (int)sizeof incoming
        || incoming.abi_version != ROBOTWEAX_SRT_PEER_HANDSHAKE_VERSION
        || incoming.available != 0 || incoming.srt_version != 0
        || incoming.flags != 0 || incoming.receiver_delay_milliseconds != 0
        || incoming.sender_delay_milliseconds != 0)
        return 17;

    SRTSOCKET group = srt_create_group(SRT_GTYPE_BROADCAST);
    if (group == SRT_INVALID_SOCK
        || (group & SRTGROUP_MASK) == 0
        || srt_getsockstate(group) != SRTS_BROKEN)
        return 15;
    if (srt_close(group) != 0 || srt_getsockstate(group) != SRTS_CLOSED)
        return 16;

    int64_t maximum_bandwidth = 250000;
    if (srt_setsockopt(socket, 0, SRTO_MAXBW,
            &maximum_bandwidth, (int)sizeof(maximum_bandwidth)) != 0)
        return 3;

    maximum_bandwidth = 0;
    int option_size = (int)sizeof(maximum_bandwidth);
    if (srt_getsockopt(socket, 0, SRTO_MAXBW,
            &maximum_bandwidth, &option_size) != 0)
        return 4;
    if (maximum_bandwidth != 250000 || option_size != (int)sizeof(int64_t))
        return 5;

    SRT_MSGCTRL control;
    srt_msgctrl_init(&control);
    if (control.msgttl != SRT_MSGTTL_INF || control.pktseq != SRT_SEQNO_NONE)
        return 6;
    if (srt_getrejectreason(socket) != SRT_REJ_UNKNOWN)
        return 12;
    if (srt_setrejectreason(socket, 1404) != 0
        || srt_getrejectreason(socket) != 1404)
        return 13;
    if (strcmp(srt_rejectreason_str(SRT_REJ_TIMEOUT),
            "Connection timeout") != 0)
        return 14;
    if (strcmp(srt_rejectreason_str(ROBOTWEAX_SRT_REJ_SIGNER_FAILED),
            "External peer-authentication signer failure")
        != 0)
        return 17;
    if (strcmp(srt_rejectreason_str(ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT),
            "External peer-authentication signer timeout")
        != 0)
        return 18;
    /* The deprecated table is indexable with every library reason. */
    if (strcmp(srt_rejectreason_msg[ROBOTWEAX_SRT_REJ_SIGNER_FAILED],
            "External peer-authentication signer failure")
            != 0
        || strcmp(srt_rejectreason_msg[ROBOTWEAX_SRT_REJ_SIGNER_TIMEOUT],
               "External peer-authentication signer timeout")
            != 0
        || strcmp(srt_rejectreason_msg[SRT_REJ_E_SIZE],
               srt_rejectreason_msg[SRT_REJ_UNKNOWN])
            != 0)
        return 33;
    {
        ROBOTWEAX_SRT_PEERAUTH_SIGNER_V1 signer = {0};
        signer.abi_version = ROBOTWEAX_SRT_PEERAUTH_SIGNER_VERSION;
        signer.struct_size = (uint32_t)sizeof(signer);
        if (signer.abi_version != 1u
            || SRTO_ROBOTWEAX_PEERAUTH_SIGNER != 0x0100002e
            || ROBOTWEAX_SRT_ESIGNER != 1064)
            return 19;
    }

    {
        bool include_ipudp = true;
        int flag_size = (int)sizeof(include_ipudp);
        if (srt_getsockflag(socket, SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP,
                &include_ipudp, &flag_size)
                != 0
            || flag_size != (int)sizeof(include_ipudp) || include_ipudp)
            return 20;
        include_ipudp = true;
        if (srt_setsockflag(socket, SRTO_ROBOTWEAX_MAXBW_INCLUDE_IPUDP,
                &include_ipudp, (int)sizeof(include_ipudp))
            != 0)
            return 21;
        ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_V1 telemetry;
        int telemetry_size = (int)sizeof(telemetry);
        if (srt_getsockflag(socket, SRTO_ROBOTWEAX_TRANSPORT_TELEMETRY,
                &telemetry, &telemetry_size)
                != 0
            || telemetry_size != (int)sizeof(telemetry)
            || telemetry.abi_version
                != ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_VERSION
            || telemetry.struct_size != (uint32_t)sizeof(telemetry)
            || (telemetry.flags
                   & ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_FLAG_MAXBW_INCLUDE_IPUDP)
                == 0u
            || (telemetry.flags & ROBOTWEAX_SRT_TRANSPORT_TELEMETRY_FLAG_GROUP)
                != 0u
            || telemetry.wire_bytes_sent != 0u
            || telemetry.pacer_late_wake_resets != 0u)
            return 22;
    }

    {
        ROBOTWEAX_SRT_PEERAUTH_V2_CREDENTIALS_V1 v2_creds = {0};
        v2_creds.abi_version = ROBOTWEAX_SRT_PEERAUTH_V2_CRED_VERSION;
        v2_creds.struct_size = (uint32_t)sizeof(v2_creds);
        v2_creds.suite_id =
            ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_X25519_MLKEM768_SHA384;
        ROBOTWEAX_SRT_PEERAUTH_V2_PIN_V1 v2_pin = {0};
        v2_pin.abi_version = ROBOTWEAX_SRT_PEERAUTH_V2_PIN_VERSION;
        v2_pin.struct_size = (uint32_t)sizeof(v2_pin);
        ROBOTWEAX_SRT_EXPORTER_V1 exporter = {0};
        exporter.abi_version = ROBOTWEAX_SRT_EXPORTER_VERSION;
        exporter.struct_size = (uint32_t)sizeof(exporter);
        if (v2_creds.abi_version != 1u || v2_pin.abi_version != 1u
            || exporter.abi_version != 1u)
            return 23;
#ifndef ROBOTWEAX_SRT_PQC
        {
            int32_t suite = ROBOTWEAX_SRT_PEERAUTH_V2_SUITE_OFF;
            int opt_len = (int)sizeof(suite);
            if (srt_getsockflag(
                    socket, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE, &suite, &opt_len)
                    != SRT_ERROR
                || srt_getlasterror(NULL) != SRT_EINVOP)
                return 24;
            if (srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_V2_SUITE,
                    &suite, (int)sizeof(suite))
                    != SRT_ERROR
                || srt_getlasterror(NULL) != SRT_EINVOP)
                return 25;
            if (srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_V2_CREDENTIALS,
                    &v2_creds, (int)sizeof(v2_creds))
                    != SRT_ERROR
                || srt_getlasterror(NULL) != SRT_EINVOP)
                return 26;
            if (srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_V2_TRUSTED,
                    &v2_pin, (int)sizeof(v2_pin))
                    != SRT_ERROR
                || srt_getlasterror(NULL) != SRT_EINVOP)
                return 27;
            int32_t dir = ROBOTWEAX_SRT_PEERAUTH_V2_DIR_FULL_DUPLEX;
            if (srt_setsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_V2_DIRECTION,
                    &dir, (int)sizeof(dir))
                    != SRT_ERROR
                || srt_getlasterror(NULL) != SRT_EINVOP)
                return 28;
            int32_t prefix = 64;
            if (srt_setsockflag(socket,
                    SRTO_ROBOTWEAX_PEERAUTH_V2_IPV6_PREFIX_BITS, &prefix,
                    (int)sizeof(prefix))
                    != SRT_ERROR
                || srt_getlasterror(NULL) != SRT_EINVOP)
                return 29;
            bool allow_self = false;
            if (srt_setsockflag(socket,
                    SRTO_ROBOTWEAX_PEERAUTH_V2_ALLOW_SELF_KEY, &allow_self,
                    (int)sizeof(allow_self))
                    != SRT_ERROR
                || srt_getlasterror(NULL) != SRT_EINVOP)
                return 30;
            uint8_t peer_kid[32] = {0};
            int kid_len = (int)sizeof(peer_kid);
            if (srt_getsockflag(socket, SRTO_ROBOTWEAX_PEERAUTH_V2_PEER_KEY_ID,
                    peer_kid, &kid_len)
                    != SRT_ERROR
                || srt_getlasterror(NULL) != SRT_EINVOP)
                return 31;
            int exp_len = (int)sizeof(exporter);
            if (srt_getsockflag(
                    socket, SRTO_ROBOTWEAX_EXPORTER, &exporter, &exp_len)
                    != SRT_ERROR
                || srt_getlasterror(NULL) != SRT_EINVOP)
                return 32;
        }
#endif
    }

    {
        struct sockaddr_in local = {0};
        int local_size = (int)sizeof(local);
        if (srt_getsockname(socket, (struct sockaddr*)&local, &local_size)
            != SRT_ERROR)
            return 7;
        if (srt_getlasterror(NULL) != SRT_ENOCONN)
            return 8;
    }

    if (srt_close(socket) != 0 || srt_getsockstate(socket) != SRTS_CLOSED)
        return 9;
    if (strcmp(srt_strerror(SRT_EINVSOCK, 0),
            "Operation not supported: Invalid socket ID") != 0)
        return 10;

    return srt_cleanup() == 0 ? 0 : 11;
}
