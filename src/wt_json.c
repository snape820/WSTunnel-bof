/*
 * wt_json.c -- just enough JSON to read the claims the server sends back.
 *
 * The server's Cookie header carries a JWT whose payload is a small object
 * written by serde. This walks that structure without allocating; strings are
 * reported as slices into the caller's buffer.
 */
#include "wt.h"

static void skip_ws(const char *b, size_t n, size_t *pos)
{
    while (*pos < n) {
        char c = b[*pos];
        if (c != ' ' && c != '\t' && c != '\r' && c != '\n')
            return;
        (*pos)++;
    }
}

/* b[start] must be '"'. */
static int raw_string(const char *b, size_t n, size_t start, size_t *end)
{
    size_t i = start + 1;

    while (i < n) {
        char c = b[i];
        if (c == '"') {
            *end = i + 1;
            return 0;
        }
        if (c == '\\') {
            if (i + 1 >= n)
                return -1;
            i += 2;
            continue;
        }
        if ((unsigned char)c < 0x20)
            return -1;
        i++;
    }
    return -1;
}

int wt_json_value(const char *b, size_t n, size_t *pos, wt_jval *v)
{
    size_t start, i;

    skip_ws(b, n, pos);
    start = *pos;
    if (start >= n)
        return -1;
    if (b[start] == '"') {
        size_t end;
        if (raw_string(b, n, start, &end) < 0)
            return -1;
        *pos = end;
        v->type = 's'; v->s = b + start; v->n = end - start;
        return 0;
    }
    if (b[start] == '{' || b[start] == '[') {
        int depth = 0;
        i = start;
        while (i < n) {
            char c = b[i];
            if (c == '"') {
                size_t end;
                if (raw_string(b, n, i, &end) < 0)
                    return -1;
                i = end;
                continue;
            }
            if (c == '{' || c == '[') {
                depth++;
            } else if (c == '}' || c == ']') {
                depth--;
                if (depth == 0) {
                    i++;
                    break;
                }
                if (depth < 0)
                    return -1;
            }
            i++;
        }
        if (depth != 0)
            return -1;
        *pos = i;
        v->type = (b[start] == '{') ? 'o' : 'a';
        v->s = b + start; v->n = i - start;
        return 0;
    }
    i = start;
    while (i < n) {
        char c = b[i];
        if ((c >= '0' && c <= '9') || c == '-' || c == '+' || c == '.' || c == 'e' || c == 'E' || (c >= 'a' && c <= 'z'))
            i++;
        else
            break;
    }
    if (i == start)
        return -1;
    *pos = i;
    v->type = 'n';
    if (i - start == 4 && memcmp(b + start, "true", 4) == 0) v->type = 't';
    else if (i - start == 5 && memcmp(b + start, "false", 5) == 0) v->type = 'f';
    else if (i - start == 4 && memcmp(b + start, "null", 4) == 0) v->type = 'z';
    v->s = b + start; v->n = i - start;
    return 0;
}

int wt_json_get(const char *buf, size_t len, const wt_jval *obj, const char *key, wt_jval *out)
{
    size_t pos, klen = strlen(key);

    if (obj->type != 'o')
        return -1;
    pos = (size_t)(obj->s - buf) + 1;
    skip_ws(buf, len, &pos);
    if (pos < len && buf[pos] == '}')
        return -1;
    for (;;) {
        wt_jval k, val;

        if (wt_json_value(buf, len, &pos, &k) < 0 || k.type != 's')
            return -1;
        skip_ws(buf, len, &pos);
        if (pos >= len || buf[pos] != ':')
            return -1;
        pos++;
        if (wt_json_value(buf, len, &pos, &val) < 0)
            return -1;
        if (k.n - 2 == klen && memcmp(k.s + 1, key, klen) == 0) {
            *out = val;
            return 0;
        }
        skip_ws(buf, len, &pos);
        if (pos >= len || buf[pos] != ',')
            return -1;
        pos++;
    }
}

int wt_json_string(const char *buf, const wt_jval *v, char *out, size_t cap)
{
    size_t i, o = 0, n;

    (void)buf;
    if (v->type != 's' || v->n < 2)
        return -1;
    n = v->n - 1;   /* index of the closing quote */
    for (i = 1; i < n; i++) {
        unsigned char c = (unsigned char)v->s[i];

        if (o + 1 >= cap)
            return -1;
        if (c != '\\') {
            out[o++] = (char)c;
            continue;
        }
        if (++i >= n)
            return -1;
        switch (v->s[i]) {
        case '"': out[o++] = '"'; break;
        case '\\': out[o++] = '\\'; break;
        case '/': out[o++] = '/'; break;
        case 'b': out[o++] = '\b'; break;
        case 'f': out[o++] = '\f'; break;
        case 'n': out[o++] = '\n'; break;
        case 'r': out[o++] = '\r'; break;
        case 't': out[o++] = '\t'; break;
        case 'u': {
            unsigned int cp = 0;
            int k;
            if (i + 4 >= n)
                return -1;
            for (k = 1; k <= 4; k++) {
                char h = v->s[i + k];
                int d;
                if (h >= '0' && h <= '9') d = h - '0';
                else if (h >= 'a' && h <= 'f') d = h - 'a' + 10;
                else if (h >= 'A' && h <= 'F') d = h - 'A' + 10;
                else return -1;
                cp = (cp << 4) | (unsigned int)d;
            }
            i += 4;
            if (o + 4 >= cap)
                return -1;
            if (cp < 0x80) {
                out[o++] = (char)cp;
            } else if (cp < 0x800) {
                out[o++] = (char)(0xc0 | (cp >> 6));
                out[o++] = (char)(0x80 | (cp & 0x3f));
            } else {
                out[o++] = (char)(0xe0 | (cp >> 12));
                out[o++] = (char)(0x80 | ((cp >> 6) & 0x3f));
                out[o++] = (char)(0x80 | (cp & 0x3f));
            }
            break;
        }
        default:
            return -1;
        }
    }
    out[o] = 0;
    return (int)o;
}

int wt_json_int(const char *buf, const wt_jval *v, long long *out)
{
    size_t i;
    unsigned long long u = 0;
    int neg = 0;

    (void)buf;
    if (v->type != 'n' || v->n == 0)
        return -1;
    i = 0;
    if (v->s[0] == '-') {
        neg = 1;
        i = 1;
    }
    if (i >= v->n)
        return -1;
    for (; i < v->n; i++) {
        if (v->s[i] < '0' || v->s[i] > '9')
            return -1;
        u = u * 10 + (unsigned long long)(v->s[i] - '0');
    }
    *out = neg ? -(long long)u : (long long)u;
    return 0;
}
