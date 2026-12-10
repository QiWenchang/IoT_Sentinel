/* Fixture for constants that reach a security-relevant place (CWE-798, CWE-321, CWE-295).
   KEY, CRED and VERIFY mark the lines that should be reported for each weakness. */
#include <stdbool.h>
#include <stddef.h>
#include <string.h>

/* --- interfaces of embedded libraries (declarations as in their public headers) --- */
typedef struct { int nr; } mbedtls_aes_context;
int mbedtls_aes_setkey_enc(mbedtls_aes_context *ctx, const unsigned char *key, unsigned int keybits);
typedef struct { int mode; } mbedtls_ssl_config;
void mbedtls_ssl_conf_authmode(mbedtls_ssl_config *conf, int authmode);
#define MBEDTLS_SSL_VERIFY_NONE 0
#define MBEDTLS_SSL_VERIFY_REQUIRED 2
struct mosquitto;
int mosquitto_username_pw_set(struct mosquitto *mosq, const char *username, const char *password);
int mosquitto_tls_insecure_set(struct mosquitto *mosq, bool value);
typedef void CURL;
int curl_easy_setopt(CURL *handle, int option, ...);
#define CURLOPT_SSL_VERIFYPEER 64
#define CURLOPT_TIMEOUT 13
typedef struct {
  const char *host;
  struct credentials_t {
    const char *username;
    struct authentication_t { const char *password; } authentication;
  } credentials;
  struct verification_t { bool skip_cert_common_name_check; } verification;
} esp_mqtt_client_config_t;
int nvs_get_blob(const char *name, unsigned char *out, size_t length);
const char *config_get(const char *name);

/* --- the project's own code --- */
struct device_login { const char *user; const char *admin_password; int retries; };
void link_set_psk(void *link, const unsigned char *psk, size_t length);
void tls_set_peer_check(void *link, int enabled);
static const unsigned char factory_key[16] = {0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
                                              0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c};
static const char *service_password = "S3rvice!";

void fixed_keys(mbedtls_aes_context *aes, void *link) {
  unsigned char stored[16] = {1, 2, 3, 4};
  mbedtls_aes_setkey_enc(aes, factory_key, 128);                 /* KEY: catalogue */
  link_set_psk(link, (const unsigned char *)"0123456789abcdef", 16); /* KEY: selected wrapper */
  nvs_get_blob("aes", stored, sizeof(stored));
  mbedtls_aes_setkey_enc(aes, stored, 128);                      /* ok: read from storage */
}

int fixed_credentials(struct mosquitto *mosq, const char *user, const char *password, const char *command) {
  const char *secret = service_password;
  esp_mqtt_client_config_t cfg = { .host = "broker.local" };
  struct device_login login = { .user = "operator", .admin_password = "admin1234", .retries = 3 }; /* CRED: selected field */
  cfg.credentials.authentication.password = "mqtt-pass";         /* CRED: catalogue, nested field */
  mosquitto_username_pw_set(mosq, "device", secret);             /* CRED: catalogue, through variables */
  mosquitto_username_pw_set(mosq, user, config_get("mqtt_pw"));  /* ok: from configuration */
  if (strcmp(password, "letmein") == 0) return 1;                /* CRED: selected comparison */
  if (strcmp(command, "status") == 0) return 2;                  /* ok: a command word */
  (void)cfg; (void)login;
  return 0;
}

void verification(mbedtls_ssl_config *conf, struct mosquitto *mosq, CURL *curl, void *link, int strict) {
  esp_mqtt_client_config_t cfg = { .verification = { .skip_cert_common_name_check = true } }; /* VERIFY: catalogue, nested */
  int mode = MBEDTLS_SSL_VERIFY_NONE;
  mbedtls_ssl_conf_authmode(conf, mode);                         /* VERIFY: through a local */
  mbedtls_ssl_conf_authmode(conf, MBEDTLS_SSL_VERIFY_REQUIRED);  /* ok */
  mosquitto_tls_insecure_set(mosq, true);                        /* VERIFY */
  mosquitto_tls_insecure_set(mosq, false);                       /* ok */
  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 0L);            /* VERIFY */
  curl_easy_setopt(curl, CURLOPT_SSL_VERIFYPEER, 1L);            /* ok */
  curl_easy_setopt(curl, CURLOPT_TIMEOUT, 0L);                   /* ok: another option */
  tls_set_peer_check(link, 0);                                   /* VERIFY: selected wrapper */
  tls_set_peer_check(link, strict);                              /* ok: not a constant */
  mbedtls_ssl_conf_authmode(conf, strict ? MBEDTLS_SSL_VERIFY_REQUIRED : MBEDTLS_SSL_VERIFY_NONE); /* ok: chosen at run time */
  (void)cfg;
}

/* A getter that hands out a fixed secret, and one that reads it from configuration. */
const char *default_admin_password(void) {
  return "changeme";                                             /* CRED: selected return */
}

const char *stored_admin_password(void) {
  return config_get("admin_pw");                                 /* ok */
}
