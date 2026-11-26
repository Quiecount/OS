#include <assert.h>
#include <stdio.h>
#include "extended_rules.h"
int main(void)
{
    assert(!syscall_user_error(0)); assert(!syscall_user_error(1024));
    assert(syscall_user_error(-2)); assert(syscall_user_error(-13));
    assert(!syscall_user_error(-512)); assert(!syscall_user_error(-513));
    assert(!syscall_user_error(-514)); assert(!syscall_user_error(-516));
    assert(!syscall_error_storm(49,49)); assert(!syscall_error_storm(100,29));
    assert(syscall_error_storm(100,30)); assert(!syscall_error_storm(100,101));
    assert(!cpu_thread_contention(19,10000000,1,2,1000,100));
    assert(!cpu_thread_contention(20,1000000,1,1,1000,100));
    assert(!cpu_thread_contention(20,999999,1,2,1000,100));
    assert(!cpu_thread_contention(20,1000000,1,2,749.9,100));
    assert(!cpu_thread_contention(20,1000000,1,2,1000,49.9));
    assert(cpu_thread_contention(20,1000000,1,2,750,50));
    puts("EXTENDED_RULES_OK"); return 0;
}
