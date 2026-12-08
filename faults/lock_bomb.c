// 场景5 故障注入：锁竞争 —— 8 个线程抢同一把 pthread 互斥锁
// 底层走 futex 系统调用，供 lock_contention 探针观测
// 增强轮（2026-11-30，吸收 dev/yu 注入器设计）：
//   临界区暂停 1ms —— 等待时长进入毫秒级，稳定可测（纯忙循环下等待仅微秒级）
//   SIGTERM/SIGINT 优雅停止 —— 置退出标志、join 全部线程，counter 用原子量无数据竞争
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdatomic.h>
#include <time.h>

#define NTHREADS 8

static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
static volatile sig_atomic_t stopping = 0;
static atomic_ulong counter;

static void on_stop(int sig)
{
    (void)sig;
    stopping = 1;
}

static void *worker(void *arg)
{
    struct timespec cs = { 0, 1000 * 1000 };   /* 临界区 1ms */

    (void)arg;
    while (!stopping) {
        pthread_mutex_lock(&lock);
        atomic_fetch_add_explicit(&counter, 1, memory_order_relaxed);
        nanosleep(&cs, NULL);      /* 持锁暂停：制造真实的排队等待 */
        pthread_mutex_unlock(&lock);
    }
    return NULL;
}

int main(void)
{
    pthread_t t[NTHREADS];
    struct timespec tick = { 0, 200 * 1000 * 1000 };

    signal(SIGINT, on_stop);
    signal(SIGTERM, on_stop);

    for (int i = 0; i < NTHREADS; i++)
        pthread_create(&t[i], NULL, worker, NULL);

    printf("[lock_bomb] %d 线程抢 1 把锁（临界区 1ms），Ctrl+C 或 SIGTERM 结束\n", NTHREADS);
    while (!stopping) {
        nanosleep(&tick, NULL);    /* 主线程只打印进度，不参与抢锁 */
        printf("[lock_bomb] counter=%lu\n", atomic_load(&counter));
    }
    for (int i = 0; i < NTHREADS; i++)
        pthread_join(t[i], NULL);
    printf("[lock_bomb] 结束：counter=%lu（%d 线程已全部 join）\n",
           atomic_load(&counter), NTHREADS);
    return 0;
}
