/* PR 574 (RDKBDEV-3755): rtRouted_ForwardMessage topic / reply_topic termination, run against the REAL rtrouted.c of the PR branch.
 * Build (from the rbus checkout of the branch, with the PR_574 patch applied for the fixed run):
 *   gcc -fsanitize=address -g -O0 -w -fno-inline -DRBUS_ALWAYS_ON -D_TIME_BITS=64 -D_FILE_OFFSET_BITS=64 -DMSG_ROUNDTRIP_TIME=1 \
 *       -Iinclude -Isrc/rbus -Isrc/core -Isrc/rtmessage -Isrc/session_manager -I/usr/include/cjson <this file> \
 *       src/rtmessage/{rtConnection,rtCipher,rtLog,rtError,rtMessageHeader,rtEncoder,rtMessage,rtSocket,rtVector,rtList,rtTime,rtString,rtSemaphore,rtRetainable,rtBase64,rtThreadPool,rtHashMap,rtMemory,rtrouteBase,local_benchmarking,rtRoutingTree}.c \
 *       -o t_bin -lcjson -lmsgpackc -pthread && ASAN_OPTIONS=detect_leaks=0 ./t_bin
 * (the test #includes rtrouted.c with main renamed, so the static function is the one from the PR) */
#define main rtrouted_real_main
#include "rtrouted.c"
#undef main
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/socket.h>
#include <unistd.h>

static int fails = 0;
#define CHECK(c, m) do { if(!(c)) { printf("FAIL: %s\n", m); fails++; } else printf("ok:   %s\n", m); } while(0)

static void run(const char* name, int fill_topic, int fill_reply, int monitor, rtError want, int expect_sent)
{
  int sv[2];
  assert(socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0);
  /* exact-size heap objects: any read behind topic/reply_topic is an AddressSanitizer error only if it leaves the object,
     so the header is the whole allocation and topic/reply_topic are filled up to the neighbouring field */
  rtMessageHeader* hdr = calloc(1, sizeof(*hdr));
  rtConnectedClient* sender = calloc(1, sizeof(*sender));
  rtConnectedClient* dest = calloc(1, sizeof(*dest));
  rtSubscription sub = { 7, dest };
  strcpy(sender->inbox, "sender");
  strcpy(dest->inbox, "dest");
  dest->fd = sv[0];
  dest->send_buffer = calloc(1, 4096);
  rtMessageHeader_Init(hdr);
  hdr->header_length = 100;
  strcpy(hdr->topic, "Device.Topic");
  strcpy(hdr->reply_topic, "reply");
  if (fill_topic == 1) memset(hdr->topic, 'A', sizeof(hdr->topic));
  if (fill_topic == 2) { memset(hdr->topic, 'A', sizeof(hdr->topic) - 1); hdr->topic[sizeof(hdr->topic) - 1] = 0; }
  if (fill_reply == 1) memset(hdr->reply_topic, 'B', sizeof(hdr->reply_topic));
  if (fill_reply == 2) { memset(hdr->reply_topic, 'B', sizeof(hdr->reply_topic) - 1); hdr->reply_topic[sizeof(hdr->reply_topic) - 1] = 0; }
  g_enable_traffic_monitor = monitor;
  uint8_t payload[4] = {1,2,3,4};
  rtError rc = rtRouted_ForwardMessage(sender, hdr, payload, 4, &sub);
  char buf[512];
  ssize_t got = recv(sv[1], buf, sizeof(buf), MSG_DONTWAIT);
  char msg[160];
  snprintf(msg, sizeof(msg), "%s: rc=%d (want %d), bytes sent %s", name, rc, want, got > 0 ? "yes" : "no");
  CHECK(rc == want && ((got > 0) == expect_sent), msg);
  close(sv[0]); close(sv[1]);
  free(dest->send_buffer); free(dest); free(sender); free(hdr);
}

int main(void)
{
  unlink("/tmp/rtrouted_traffic_monitor");
  run("terminated topics, monitor on", 0, 0, 1, RT_OK, 1);
  run("terminated topics, monitor off", 0, 0, 0, RT_OK, 1);
  run("unterminated topic, monitor off", 1, 0, 0, RT_ERROR, 0);
  run("unterminated reply_topic, monitor off", 0, 1, 0, RT_ERROR, 0);
  run("unterminated topic, monitor on", 1, 0, 1, RT_ERROR, 0);
  run("unterminated reply_topic, monitor on", 0, 1, 1, RT_ERROR, 0);
  run("both unterminated, monitor on", 1, 1, 1, RT_ERROR, 0);
  run("255-character topic, monitor on", 2, 0, 1, RT_OK, 1);
  run("255-character reply_topic, monitor on", 0, 2, 1, RT_OK, 1);
  printf("%s (%d failures)\n", fails ? "FAILED" : "ALL PASSED", fails);
  return fails != 0;
}
