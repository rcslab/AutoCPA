#pragma once

#include "bcpid_p.hh"

void bcpid_thread_replay_kernel_objects(bcpid_thread_context &td);

void bcpid_thread_garbage_collect(bcpid_thread_context &td);

int bcpid_thread_save(bcpid_thread_context &td);

int bcpid_thread_event_handler_callchain(bcpid_thread_context &ctx,
    const struct pmclog_ev &ev);