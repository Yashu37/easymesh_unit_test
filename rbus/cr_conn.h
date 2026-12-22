/*
 * cr_conn.h - the struct _cr_listener and struct _rtConnection definitions copied verbatim from the CURRENT upstream rbus develop (src/rtmessage/rtConnection.c, lines 87-135; the WITH_SPAKE2
 * members are left out because this build is WITHOUT_SPAKE2; atomic_uint_least32_t sequence_number is written uint32_t because C++ has no such type and the member is never used by the function).
 * Shared by the ConnectAndRegister handler copy and its runner.
 */
#ifndef CR_CONN_H
#define CR_CONN_H
#include <pthread.h>
#include <sys/socket.h>
#include <stdint.h>
#include <unistd.h>
#include <rtMessageHeader.h>
#include <rtMessage.h>
#include <rtConnection.h>
#include <rtList.h>
#include <rtTime.h>
#define RTMSG_LISTENERS_MAX 128
struct _cr_listener
{
  int                     in_use;
  void*                   closure;
  char*                   expression;
  uint32_t                subscription_id;
  rtMessageCallback       callback;
};

struct _cr_conn
{
  int                     fd;
  struct sockaddr_storage local_endpoint;
  struct sockaddr_storage remote_endpoint;
  uint8_t*                send_buffer;
  int                     send_buffer_in_use;
  uint8_t*                recv_buffer;
  int                     recv_buffer_capacity;
  uint32_t                sequence_number;
  char*                   application_name;
  int                     max_retries;
  rtConnectionState       state;
  char                    inbox_name[RTMSG_HEADER_MAX_TOPIC_LENGTH];
  struct _cr_listener      listeners[RTMSG_LISTENERS_MAX];
  pthread_mutex_t         mutex;
  rtList                  pending_requests_list;
  rtList                  callback_message_list;
  rtMessageCallback       default_callback;
  void*                   default_closure;
  unsigned int            run_threads;
  pthread_t               reader_thread;
  pthread_t               callback_thread;
  pthread_mutex_t         callback_message_mutex;
  pthread_cond_t          callback_message_cond;
  pthread_mutex_t         reconnect_mutex;
  rtTime_t                reader_reconnect_time;
  rtTime_t                sender_reconnect_time;
  rtTime_t                reconnect_time;
  rtTime_t                start_time;
  int                     reconnect_in_progress;
  pid_t                   read_tid;
};
#endif
