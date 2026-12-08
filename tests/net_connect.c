/* 场景6 测试客户端：TCP 建连循环（阻塞 connect —— 真实建连延迟落在 syscall 时长里）
 * 用法：./build/net_connect [端口，默认 8080] [持续秒数，默认 20]
 * 背景：Python socket.create_connection 内部走非阻塞 connect（syscall 立即返回
 * -EINPROGRESS，SYN-ACK 等待在 poll 里），探针的 sys_exit_connect 配对测不到
 * 建连延迟；本客户端用默认阻塞 socket，connect 阻塞到 SYN-ACK —— 配对时长 = 真实建连延迟。
 * 输出：自测摘要 JSON（真值：connects / avg_ms / max_ms），与探针 duration_ns 对照。
 * 配合 tc netem 注入：tc qdisc add dev lo root netem delay 100ms
 */
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static double now_s(void)
{
    struct timespec ts;

    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

int main(int argc, char **argv)
{
    int port = argc > 1 ? atoi(argv[1]) : 8080;
    double seconds = argc > 2 ? atof(argv[2]) : 20.0;
    struct sockaddr_in addr;
    long n = 0;
    double sum_ms = 0.0, max_ms = 0.0, start = now_s();

    addr.sin_family = AF_INET;
    addr.sin_port = htons((unsigned short)port);
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    while (now_s() - start < seconds) {
        int fd = socket(AF_INET, SOCK_STREAM, 0);   /* 默认阻塞 */
        double t0 = now_s();

        if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
            double ms = (now_s() - t0) * 1000.0;

            sum_ms += ms;
            if (ms > max_ms)
                max_ms = ms;
            n++;
        }
        close(fd);
    }
    printf("{\"connects\": %ld, \"avg_ms\": %.3f, \"max_ms\": %.3f}\n",
           n, n ? sum_ms / n : 0.0, max_ms);
    return 0;
}
