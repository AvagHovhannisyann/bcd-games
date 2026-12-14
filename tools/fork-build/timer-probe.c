/* Fork builds only (tools/fork-build/prep.sh early): how late does this machine wake a thread?
 * tests/host/check-swap-diag.py runs the D3D12 drain with its 2 s slices scaled to 50 ms
 * (pthread_cond_timedwait on CLOCK_REALTIME) against a worker that sleeps 175 ms, and expects at
 * least two slices to time out. This measures the same two waits on the build machine, so a
 * failure there can be told apart: a late timer or a wrong result. Prints one line, never fails. */
#include <errno.h>
#include <pthread.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

int main(void) {
    pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t c = PTHREAD_COND_INITIALIZER;
    double worst = 0, sum = 0, sleep_late;
    int i, n = 20, early = 0;
    pthread_mutex_lock(&m);
    for (i = 0; i < n; i++) {
        struct timespec ts;
        double t0 = now_ms(), late;
        int r;
        clock_gettime(CLOCK_REALTIME, &ts);
        ts.tv_nsec += 50 * 1000000L;
        ts.tv_sec += ts.tv_nsec / 1000000000L;
        ts.tv_nsec %= 1000000000L;
        r = pthread_cond_timedwait(&c, &m, &ts);
        late = now_ms() - t0 - 50.0;
        if (r != ETIMEDOUT) early++;
        sum += late;
        if (late > worst) worst = late;
    }
    pthread_mutex_unlock(&m);
    {
        double t0 = now_ms();
        usleep(175 * 1000);
        sleep_late = now_ms() - t0 - 175.0;
    }
    printf("timer probe: 50 ms timed wait x%d: late by %.1f ms on average, %.1f ms at worst, %d returned before timing out; "
           "175 ms usleep late by %.1f ms\n", n, sum / n, worst, early, sleep_late);
    return 0;
}
