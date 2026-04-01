//
// Created by xav on 3/3/26.
//

#ifndef BASE64_UTIL_H
#define BASE64_UTIL_H

namespace base64_util
{
    static constexpr char B64_TABLE[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    typedef void (*b64_output_fn)(const char* data, size_t len, void* user);

    typedef struct
    {
        uint8_t leftover[2];
        size_t leftover_len;
        b64_output_fn output;
        void* user_ctx;
    } b64_encode_ctx_t;

    static void encode_block(const uint8_t in[3], char out[4])
    {
        out[0] = B64_TABLE[(in[0] >> 2) & 0x3F];
        out[1] = B64_TABLE[((in[0] & 0x03) << 4) | (in[1] >> 4)];
        out[2] = B64_TABLE[((in[1] & 0x0F) << 2) | (in[2] >> 6)];
        out[3] = B64_TABLE[in[2] & 0x3F];
    }

    inline void b64_encode_init(b64_encode_ctx_t* ctx, b64_output_fn output, void* user_ctx)
    {
        ctx->leftover_len = 0;
        ctx->output = output;
        ctx->user_ctx = user_ctx;
    }

    inline void b64_encode(b64_encode_ctx_t* ctx, const uint8_t* data, size_t len)
    {
        size_t i = 0;

        // Fill leftover if present
        if (ctx->leftover_len > 0)
        {
            while (ctx->leftover_len < 3 && i < len)
            {
                ctx->leftover[ctx->leftover_len++] = data[i++];
            }

            if (ctx->leftover_len == 3)
            {
                char out[4];
                encode_block(ctx->leftover, out);
                ctx->output(out, 4, ctx->user_ctx);
                ctx->leftover_len = 0;
            }
        }

        // Encode full blocks directly
        while (i + 2 < len)
        {
            char out[4];
            encode_block(&data[i], out);
            ctx->output(out, 4, ctx->user_ctx);
            i += 3;
        }

        // Store remaining 1 or 2 bytes
        while (i < len)
        {
            ctx->leftover[ctx->leftover_len++] = data[i++];
        }
    }

    inline void b64_encode_finalize(b64_encode_ctx_t* ctx)
    {
        if (ctx->leftover_len == 0)
            return;

        char out[4];

        if (ctx->leftover_len == 1)
        {
            uint8_t b0 = ctx->leftover[0];
            out[0] = B64_TABLE[(b0 >> 2) & 0x3F];
            out[1] = B64_TABLE[(b0 & 0x03) << 4];
            out[2] = '=';
            out[3] = '=';
        }
        else
        {
            // 2 bytes
            uint8_t b0 = ctx->leftover[0];
            uint8_t b1 = ctx->leftover[1];
            out[0] = B64_TABLE[(b0 >> 2) & 0x3F];
            out[1] = B64_TABLE[((b0 & 0x03) << 4) | (b1 >> 4)];
            out[2] = B64_TABLE[(b1 & 0x0F) << 2];
            out[3] = '=';
        }

        ctx->output(out, 4, ctx->user_ctx);
        ctx->leftover_len = 0;
    }

    typedef struct
    {
        char leftover[4];
        size_t leftover_len;
        b64_output_fn output;
        void* user_ctx;
    } b64_decode_ctx_t;

    static inline int8_t b64_reverse(char c)
    {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '+') return 62;
        if (c == '/') return 63;
        if (c == '=') return -2; // padding
        return -1; // invalid
    }

    inline void b64_decode_init(b64_decode_ctx_t* ctx,
                                b64_output_fn output,
                                void* user_ctx)
    {
        ctx->leftover_len = 0;
        ctx->output = output;
        ctx->user_ctx = user_ctx;
    }

    static void decode_block(const char in[4],
                             uint8_t out[3],
                             size_t& out_len)
    {
        int8_t v0 = b64_reverse(in[0]);
        int8_t v1 = b64_reverse(in[1]);
        int8_t v2 = b64_reverse(in[2]);
        int8_t v3 = b64_reverse(in[3]);

        out[0] = (v0 << 2) | (v1 >> 4);

        if (v2 == -2) // ==
        {
            out_len = 1;
            return;
        }

        out[1] = ((v1 & 0x0F) << 4) | (v2 >> 2);

        if (v3 == -2) // =
        {
            out_len = 2;
            return;
        }

        out[2] = ((v2 & 0x03) << 6) | v3;
        out_len = 3;
    }

    inline void b64_decode(b64_decode_ctx_t* ctx,
                           const char* data,
                           size_t len)
    {
        size_t i = 0;

        while (i < len)
        {
            char c = data[i++];

            // Ignore whitespace
            if (c == '\r' || c == '\n' || c == ' ' || c == '\t')
                continue;

            ctx->leftover[ctx->leftover_len++] = c;

            if (ctx->leftover_len == 4)
            {
                uint8_t out[3];
                size_t out_len = 0;

                decode_block(ctx->leftover, out, out_len);

                if (out_len > 0)
                    ctx->output((const char*)out, out_len, ctx->user_ctx);

                ctx->leftover_len = 0;
            }
        }
    }

    inline void b64_decode_finalize(b64_decode_ctx_t* ctx)
    {
        ctx->leftover_len = 0;
    }

    inline size_t b64_encoded_length(size_t input_len)
    {
        return 4 * ((input_len + 2) / 3);
    }

    inline size_t encode(
        const uint8_t* data,
        size_t len,
        uint8_t* buffer,
        size_t buffer_len)
    {
        if (!data || !buffer)
            return 0;

        const size_t required = b64_encoded_length(len);

        if (buffer_len < required)
            return 0;

        size_t written = 0;

        auto output = [](const char* out, size_t out_len, void* user)
        {
            auto ctx = static_cast<size_t*>(user);
            size_t& offset = ctx[0];
            uint8_t* buf = reinterpret_cast<uint8_t*>(ctx[1]);

            memcpy(buf + offset, out, out_len);
            offset += out_len;
        };

        size_t state[2];
        state[0] = 0;
        state[1] = (size_t)buffer; // buffer pointer

        b64_encode_ctx_t ctx;
        b64_encode_init(&ctx, output, state);
        b64_encode(&ctx, data, len);
        b64_encode_finalize(&ctx);

        written = state[0];
        return written;
    }
}

#endif //BASE64_UTIL_H
