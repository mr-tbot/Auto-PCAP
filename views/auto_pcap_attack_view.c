#include "auto_pcap_attack_view.h"
#include <gui/elements.h>
#include <furi.h>
#include <string.h>
#include <stdio.h>

#define LOG_BUF 512
#define SPLIT_X 95 // left log region 0..94, right counter 95..127
#define MAX_LINES 7

struct AutoPcapAttackView {
    View* view;
};

typedef struct {
    uint32_t captures;
    char log[LOG_BUF];
} AttackModel;

#define LINE_CHARS 15 // max chars that fit in the left column

static void attack_view_draw(Canvas* canvas, void* _model) {
    AttackModel* m = _model;
    canvas_clear(canvas);
    canvas_set_color(canvas, ColorBlack);

    // ---- left region: last few log lines (drawn first) ----
    canvas_set_font(canvas, FontSecondary);
    const char* starts[64];
    int nlines = 0;
    const char* p = m->log;
    starts[nlines++] = p;
    while(*p && nlines < 64) {
        if(*p == '\n') starts[nlines++] = p + 1;
        p++;
    }
    int first = nlines > MAX_LINES ? nlines - MAX_LINES : 0;
    int y = 8;
    for(int i = first; i < nlines; i++) {
        const char* ls = starts[i];
        char line[LINE_CHARS + 1];
        int j = 0;
        while(ls[j] && ls[j] != '\n' && j < LINE_CHARS) {
            line[j] = ls[j];
            j++;
        }
        line[j] = '\0';
        if(line[0] != '\0') canvas_draw_str(canvas, 0, y, line);
        y += 9;
        if(y > 63) break;
    }

    // ---- right column: live capture counter (drawn LAST, on top) ----
    // wipe the column so no log text can bleed under it
    canvas_set_color(canvas, ColorWhite);
    canvas_draw_box(canvas, SPLIT_X + 1, 0, 128 - (SPLIT_X + 1), 64);
    canvas_set_color(canvas, ColorBlack);
    canvas_draw_line(canvas, SPLIT_X, 0, SPLIT_X, 63);
    const int cx = (SPLIT_X + 128) / 2;
    canvas_set_font(canvas, FontSecondary);
    canvas_draw_str_aligned(canvas, cx, 2, AlignCenter, AlignTop, "CAPS");
    char num[12];
    snprintf(num, sizeof(num), "%lu", (unsigned long)m->captures);
    if(strlen(num) <= 3) {
        canvas_set_font(canvas, FontBigNumbers);
    } else {
        canvas_set_font(canvas, FontPrimary);
    }
    canvas_draw_str_aligned(canvas, cx, 38, AlignCenter, AlignCenter, num);
}

AutoPcapAttackView* auto_pcap_attack_view_alloc(void) {
    AutoPcapAttackView* v = malloc(sizeof(AutoPcapAttackView));
    v->view = view_alloc();
    view_allocate_model(v->view, ViewModelTypeLocking, sizeof(AttackModel));
    view_set_draw_callback(v->view, attack_view_draw);
    return v;
}

void auto_pcap_attack_view_free(AutoPcapAttackView* v) {
    view_free(v->view);
    free(v);
}

View* auto_pcap_attack_view_get_view(AutoPcapAttackView* v) {
    return v->view;
}

void auto_pcap_attack_view_reset(AutoPcapAttackView* v) {
    with_view_model(
        v->view,
        AttackModel * m,
        {
            m->captures = 0;
            m->log[0] = '\0';
        },
        true);
}

void auto_pcap_attack_view_update(AutoPcapAttackView* v, const char* log_tail, uint32_t captures) {
    with_view_model(
        v->view,
        AttackModel * m,
        {
            m->captures = captures;
            strncpy(m->log, log_tail ? log_tail : "", LOG_BUF - 1);
            m->log[LOG_BUF - 1] = '\0';
        },
        true);
}
