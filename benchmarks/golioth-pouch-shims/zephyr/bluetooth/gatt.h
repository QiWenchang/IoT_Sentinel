/* Models the callback fields for extraction; ABI and runtime are not modeled. */
#pragma once
#include <stddef.h>
#include <stdint.h>
#include <sys/types.h>
#include <zephyr/bluetooth/bluetooth.h>
#include <zephyr/bluetooth/uuid.h>
struct bt_gatt_attr;
typedef ssize_t (*bt_gatt_read_fn)(struct bt_conn *, const struct bt_gatt_attr *, void *, uint16_t, uint16_t);
typedef ssize_t (*bt_gatt_write_fn)(struct bt_conn *, const struct bt_gatt_attr *, const void *, uint16_t, uint16_t, uint8_t);
struct bt_gatt_attr { const struct bt_uuid *uuid; uint16_t perm; bt_gatt_read_fn read; bt_gatt_write_fn write; void *user_data; };
struct bt_gatt_chrc { const struct bt_uuid *uuid; uint16_t value_handle; uint8_t properties; };
ssize_t bt_gatt_attr_read_chrc(struct bt_conn *, const struct bt_gatt_attr *, void *, uint16_t, uint16_t);
#define BT_GATT_ATTRIBUTE(u, p, r, w, d) { (u), (p), (r), (w), (d) }
#define BT_GATT_CHRC_INIT(u, h, p) { (u), (h), (p) }
#define BT_GATT_CHRC_READ 2
#define BT_GATT_CHRC_WRITE 8
#define BT_GATT_PERM_READ 1
#define BT_GATT_PERM_READ_AUTHEN 1
#define BT_GATT_PERM_READ_LESC 2
#define BT_GATT_PERM_WRITE_AUTHEN 4
#define BT_GATT_PERM_WRITE_LESC 8
#define BT_ATT_ERR_NOT_SUPPORTED 6
#define BT_ATT_ERR_UNLIKELY 14
#define BT_ATT_ERR_INSUFFICIENT_RESOURCES 17
#define BT_ATT_ERR_INVALID_ATTRIBUTE_LEN 13
#define BT_GATT_ERR(code) (-(code))
