#include <EndpointSecurity/EndpointSecurity.h>
#include <dispatch/dispatch.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

// This optional client only matches enrolled executable paths. No disk, network,
// user prompts or bundle parsing on the kernel authorization deadline.
typedef struct {
  const char *path;
  size_t length;
  unsigned char hash[20];
} pin;

static int parse(pin *rule, const char *hex, const char *path) {
  if (strlen(hex) != 40 || strspn(hex, "0123456789abcdef") != 40 ||
      strncmp(path, "/Applications/", 14) || !strstr(path, ".app/Contents/MacOS/") ||
      strstr(path, "/../") || strstr(path, "/./") || strstr(path, "//")) return 0;
  rule->path = path;
  rule->length = strlen(path);
  for (int i = 0; i < 20; i++) {
    if (sscanf(hex + 2*i, "%2hhx", &rule->hash[i]) != 1) return 0;
  }
  return 1;
}

static es_auth_result_t decision(const pin *rules, size_t count, const char *path,
                                 size_t length, const unsigned char *hash) {
  for (size_t i = 0; i < count; i++) {
    if (rules[i].length == length && !memcmp(rules[i].path, path, length)) {
      return !memcmp(rules[i].hash, hash, 20) ? ES_AUTH_RESULT_ALLOW : ES_AUTH_RESULT_DENY;
    }
  }
  return ES_AUTH_RESULT_ALLOW;
}

#ifdef POLICY_TEST
#include <assert.h>
int main(void) {
  const char *example = "/Applications/Example.app/Contents/MacOS/Example";
  pin rule;
  assert(parse(&rule, "0011223344556677889900112233445566778899", example));
  unsigned char changed[20] = {0};
  assert(decision(&rule, 1, example, strlen(example), rule.hash) == ES_AUTH_RESULT_ALLOW);
  assert(decision(&rule, 1, example, strlen(example), changed) == ES_AUTH_RESULT_DENY);
  assert(decision(&rule, 1, "/bin/sh", 7, changed) == ES_AUTH_RESULT_ALLOW);
  assert(!parse(&rule, "bad", example));
  puts("Endpoint policy allowed the pinned build and unrelated path, held a replacement");
}
#else
int main(int argc, char **argv) {
  static pin rules[256];
  if (argc < 3 || !(argc % 2) || argc > 513 || geteuid() != 0) {
    fputs("Requires an authorized root client and reviewed CDHash/executable pairs.\n", stderr);
    return 2;
  }
  size_t count = (argc - 1) / 2;
  for (size_t i = 0; i < count; i++) {
    if (!parse(&rules[i], argv[1+2*i], argv[2+2*i])) return 2;
    for (size_t j = 0; j < i; j++) if (!strcmp(rules[j].path, rules[i].path)) return 2;
  }
  es_client_t *client = NULL;
  es_new_client_result_t status = es_new_client(&client, ^(es_client_t *c, const es_message_t *msg) {
    const es_process_t *target = msg->event.exec.target;
    const es_file_t *exe = target->executable;
    es_auth_result_t result = exe->path_truncated ? ES_AUTH_RESULT_ALLOW :
      decision(rules, count, exe->path.data, exe->path.length, target->cdhash);
    es_respond_result_t answer = es_respond_auth_result(c, msg, result, false);
    if (answer != ES_RESPOND_RESULT_SUCCESS || result == ES_AUTH_RESULT_DENY) {
      dispatch_async(dispatch_get_global_queue(QOS_CLASS_UTILITY, 0), ^{
        fputs(answer == ES_RESPOND_RESULT_SUCCESS ? "Held changed executable.\n" :
          "Authorization response failed. Enforcement unknown.\n", stderr);
      });
    }
  });
  if (status != ES_NEW_CLIENT_RESULT_SUCCESS) {
    fprintf(stderr, "Endpoint Security unavailable (%d). No enforcement.\n", status);
    return 1;
  }
  es_event_type_t event = ES_EVENT_TYPE_AUTH_EXEC;
  if (es_subscribe(client, &event, 1) != ES_RETURN_SUCCESS) {
    es_delete_client(client);
    return 1;
  }
  dispatch_main();
}
#endif
