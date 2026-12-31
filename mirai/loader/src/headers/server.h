#pragma once

#include <sys/epoll.h>
#include "includes.h"
#include "telnet_info.h"
#include "connection.h"

struct server {
    uint32_t max_open;
    uint32_t estab_conns_len;
    volatile uint32_t curr_open;
    volatile uint32_t total_input, total_logins, total_echoes, total_wgets, total_tftps, total_successes, total_failures;
    const char *wget_host_ip, *tftp_host_ip;
    struct server_worker *workers;
    struct connection **estab_conns;
    ipv4_t *bind_addrs;
    pthread_t to_thrd;
    port_t wget_host_port;
    uint8_t workers_len, workers_started, bind_addrs_len;
    BOOL timeout_started;
    volatile uint32_t curr_worker_child;
    volatile int stopping;
};

struct server_worker {
    struct server *srv;
    int efd;
    pthread_t thread;
    uint8_t thread_id;
};

struct server *server_create(uint8_t threads, uint8_t addr_len, ipv4_t *addrs, uint32_t max_open,
                             const char *wghip, port_t wghp, const char *thip);
void server_destroy(struct server *srv);
void server_queue_telnet(struct server *srv, struct telnet_info *info);
void server_telnet_probe(struct server *srv, struct telnet_info *info);
