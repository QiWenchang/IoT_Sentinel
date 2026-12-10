#pragma once
#include <stdint.h>
struct bt_conn;
#define BT_HCI_ERR_REMOTE_USER_TERM_CONN 0x13
int bt_conn_disconnect(struct bt_conn *conn, uint8_t reason);
