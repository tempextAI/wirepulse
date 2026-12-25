/*
 * opentui_term_abi.h — Versioned C ABI (v1) for OpenTUI terminal rendering and input.
 * Copyright (c) 2026 Tempext Corporation <no-reply@tempext.com>
 *
 * All functions are synchronous, non-generic, panic-safe, and return zero on success
 * or a negative status code on failure.
 */
#ifndef OPENTUI_TERM_ABI_H
#define OPENTUI_TERM_ABI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OPENTUI_TERM_ABI_VERSION 1u

/* Status codes */
#define OT_OK 0
#define OT_ERR_NULL (-1)
#define OT_ERR_INVALID (-2)
#define OT_ERR_IO (-3)
#define OT_ERR_BUFFER_TOO_SMALL (-4)
#define OT_ERR_PANIC (-5)

/* ColorSupport values */
#define OT_COLOR_NONE 0u
#define OT_COLOR_BASIC 1u
#define OT_COLOR_EXTENDED 2u
#define OT_COLOR_TRUECOLOR 3u

/* Alignment values */
#define OT_ALIGN_START 0u
#define OT_ALIGN_CENTER 1u
#define OT_ALIGN_END 2u

/* TextAttributes bits */
#define OT_ATTR_BOLD 0x01u
#define OT_ATTR_UNDERLINE 0x08u
#define OT_ATTR_INVERSE 0x20u

/* KeyEventType values */
#define OT_KEY_PRESS 0u
#define OT_KEY_REPEAT 1u
#define OT_KEY_RELEASE 2u

/* KeyModifiers bits */
#define OT_MOD_SHIFT 0x01u
#define OT_MOD_ALT 0x02u
#define OT_MOD_CTRL 0x04u
#define OT_MOD_SUPER 0x08u

/* Flat key codes */
#define OT_KEYCODE_NONE 0u
#define OT_KEYCODE_CHAR 1u
#define OT_KEYCODE_UP 2u
#define OT_KEYCODE_DOWN 3u
#define OT_KEYCODE_LEFT 4u
#define OT_KEYCODE_RIGHT 5u
#define OT_KEYCODE_PAGE_UP 6u
#define OT_KEYCODE_PAGE_DOWN 7u
#define OT_KEYCODE_HOME 8u
#define OT_KEYCODE_END 9u
#define OT_KEYCODE_ENTER 10u
#define OT_KEYCODE_ESC 11u
#define OT_KEYCODE_DELETE 12u
#define OT_KEYCODE_CTRL_C 13u
#define OT_KEYCODE_TAB 14u
#define OT_KEYCODE_BACKSPACE 15u

typedef struct OtRenderer OtRenderer;
typedef struct OtBuffer OtBuffer;
typedef struct OtInput OtInput;

typedef struct OtRgba {
    float r;
    float g;
    float b;
    float a;
} OtRgba;

typedef struct OtStyle {
    OtRgba fg;
    OtRgba bg;
    uint8_t has_fg;
    uint8_t has_bg;
    uint16_t _pad;
    uint32_t attrs;
} OtStyle;

typedef struct OtKeyEvent {
    uint32_t code;
    uint32_t ch;
    uint8_t event_type;
    uint8_t modifiers;
    uint16_t _pad;
} OtKeyEvent;

uint32_t ot_abi_version(void);
int32_t ot_terminal_size(uint32_t *out_w, uint32_t *out_h);
void ot_terminal_size_or_default(uint32_t *out_w, uint32_t *out_h);
int32_t ot_poll_stdin(uint64_t timeout_ms, uint8_t *out_ready);

int32_t ot_renderer_open(
    uint32_t width,
    uint32_t height,
    OtRenderer **out_handle,
    uint8_t *out_color_support
);
int32_t ot_renderer_close(OtRenderer *handle);
int32_t ot_renderer_size(const OtRenderer *handle, uint32_t *out_w, uint32_t *out_h);
int32_t ot_renderer_resize(OtRenderer *handle, uint32_t width, uint32_t height);
int32_t ot_renderer_set_color_support(OtRenderer *handle, uint8_t color_support);
int32_t ot_renderer_present(OtRenderer *handle);
int32_t ot_renderer_poll_output(OtRenderer *handle);
int32_t ot_renderer_fill_rect(
    OtRenderer *handle,
    uint32_t x,
    uint32_t y,
    uint32_t w,
    uint32_t h,
    OtRgba bg
);
int32_t ot_renderer_draw_box(
    OtRenderer *handle,
    uint32_t x,
    uint32_t y,
    uint32_t w,
    uint32_t h,
    OtStyle style,
    uint8_t ascii
);
int32_t ot_renderer_draw_text(
    OtRenderer *handle,
    uint32_t x,
    uint32_t y,
    uint32_t max_w,
    uint8_t align,
    uint8_t unicode,
    const uint8_t *text_ptr,
    size_t text_len,
    OtStyle style
);

OtBuffer *ot_buffer_new(uint32_t width, uint32_t height);
void ot_buffer_free(OtBuffer *buf);
int32_t ot_buffer_size(const OtBuffer *buf, uint32_t *out_w, uint32_t *out_h);
int32_t ot_buffer_fill_rect(
    OtBuffer *buf,
    uint32_t x,
    uint32_t y,
    uint32_t w,
    uint32_t h,
    OtRgba bg
);
int32_t ot_buffer_draw_box(
    OtBuffer *buf,
    uint32_t x,
    uint32_t y,
    uint32_t w,
    uint32_t h,
    OtStyle style,
    uint8_t ascii
);
int32_t ot_buffer_draw_text(
    OtBuffer *buf,
    uint32_t x,
    uint32_t y,
    uint32_t max_w,
    uint8_t align,
    uint8_t unicode,
    const uint8_t *text_ptr,
    size_t text_len,
    OtStyle style
);
int32_t ot_buffer_cell_bg(
    const OtBuffer *buf,
    uint32_t x,
    uint32_t y,
    OtRgba *out_bg
);
int32_t ot_buffer_plain_text(
    const OtBuffer *buf,
    uint8_t *out_buf,
    size_t cap,
    size_t *out_len
);

OtInput *ot_input_new(void);
void ot_input_free(OtInput *input);
uint64_t ot_input_lone_esc_delay_ms(void);
int32_t ot_input_feed(
    OtInput *input,
    const uint8_t *bytes_ptr,
    size_t bytes_len,
    uint64_t now_ms,
    OtKeyEvent *out_events,
    size_t out_cap,
    size_t *out_count,
    uint8_t *out_pending_esc
);

#ifdef __cplusplus
}
#endif

#endif /* OPENTUI_TERM_ABI_H */
