// What reading an atKeys file makes of a field that is missing, null, or not
// a string. The Dart SDK writes "apkamSymmetricKey" and "enrollmentId" as null
// for keys with no enrollment.
#include <atclient/atkeys_file.h>
#include <atlogger/atlogger.h>
#include <stdio.h>
#include <string.h>

static int failures = 0;

static void check(const char *what, int ok) {
  if (!ok) {
    failures++;
    fprintf(stderr, "FAILED: %s\n", what);
  }
}

// The five required fields, each a string, then |rest|
static void build(char *out, size_t out_size, const char *required[5], const char *rest) {
  static const char *names[5] = {"aesPkamPublicKey", "aesPkamPrivateKey", "aesEncryptPublicKey",
                                 "aesEncryptPrivateKey", "selfEncryptionKey"};
  size_t n = (size_t)snprintf(out, out_size, "{");
  for (int i = 0; i < 5; i++) {
    if (required[i] == NULL) {
      continue; // field left out
    }
    n += (size_t)snprintf(out + n, out_size - n, "\"%s\":%s,", names[i], required[i]);
  }
  snprintf(out + n, out_size - n, "\"@alice\":\"c2VsZg==\"%s}", rest);
}

static int read_file(const char *json, atclient_atkeys_file *file) {
  atclient_atkeys_file_init(file);
  return atclient_atkeys_file_from_string(file, json);
}

int main(void) {
  // Each refused file is logged as an error, which these tests cause on purpose
  atlogger_set_logging_level(ATLOGGER_LOGGING_LEVEL_NONE);

  const char *good[5] = {"\"cGtwdWI=\"", "\"cGtwcml2\"", "\"ZW5jcHVi\"", "\"ZW5jcHJpdg==\"", "\"c2VsZg==\""};
  char json[1024];
  atclient_atkeys_file file;

  build(json, sizeof(json), good, "");
  check("A file with neither APKAM field is read", read_file(json, &file) == 0);
  check("With no enrollmentId, none is set", !atclient_atkeys_file_is_enrollment_id_str_initialized(&file));
  check("A required field is read as written",
        atclient_atkeys_file_is_self_encryption_key_str_initialized(&file) &&
            strcmp(file.self_encryption_key_str, "c2VsZg==") == 0);
  atclient_atkeys_file_free(&file);

  build(json, sizeof(json), good, ",\"apkamSymmetricKey\":null,\"enrollmentId\":null");
  check("A file whose APKAM fields are null is read", read_file(json, &file) == 0);
  check("A null enrollmentId sets none", !atclient_atkeys_file_is_enrollment_id_str_initialized(&file));
  check("A null apkamSymmetricKey sets none", !atclient_atkeys_file_is_apkam_symmetric_key_str_initialized(&file));
  atclient_atkeys_file_free(&file);

  build(json, sizeof(json), good, ",\"apkamSymmetricKey\":\"YXBrYW0=\",\"enrollmentId\":\"abc-123\"");
  check("A file with both APKAM fields is read", read_file(json, &file) == 0);
  check("The enrollmentId is read as written", atclient_atkeys_file_is_enrollment_id_str_initialized(&file) &&
                                                   strcmp(file.enrollment_id_str, "abc-123") == 0);
  check("The apkamSymmetricKey is read as written",
        atclient_atkeys_file_is_apkam_symmetric_key_str_initialized(&file) &&
            strcmp(file.apkam_symmetric_key_str, "YXBrYW0=") == 0);
  atclient_atkeys_file_free(&file);

  build(json, sizeof(json), good, ",\"apkamSymmetricKey\":7,\"enrollmentId\":{\"id\":\"abc\"}");
  check("APKAM fields that are not strings are passed over", read_file(json, &file) == 0);
  check("An enrollmentId that is not a string sets none", !atclient_atkeys_file_is_enrollment_id_str_initialized(&file));
  atclient_atkeys_file_free(&file);

  const char *bad_values[] = {NULL, "null", "42", "[\"a\"]"};
  const char *bad_names[] = {"left out", "null", "a number", "a list"};
  for (int field = 0; field < 5; field++) {
    for (int bad = 0; bad < 4; bad++) {
      const char *required[5];
      memcpy(required, good, sizeof(required));
      required[field] = bad_values[bad];
      build(json, sizeof(json), required, "");
      char what[96];
      snprintf(what, sizeof(what), "A file whose required field %d is %s is refused", field, bad_names[bad]);
      check(what, read_file(json, &file) != 0);
      atclient_atkeys_file_free(&file);
    }
  }

  check("Text that is not JSON is refused", read_file("not json", &file) != 0);
  atclient_atkeys_file_free(&file);

  if (failures > 0) {
    fprintf(stderr, "%d checks failed\n", failures);
  }
  return failures;
}
