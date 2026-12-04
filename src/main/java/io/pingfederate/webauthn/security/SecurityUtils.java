package io.pingfederate.webauthn.security;

import javax.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.regex.Pattern;

/**
 * Utilitarios de seguranca Web e validacao de entrada (CSRF, CSP Nonce, HTML/JSON Escaping e sanitizacao).
 */
public final class SecurityUtils {

    private static final SecureRandom SECURE_RANDOM = new SecureRandom();
    private static final Pattern SAFE_USERNAME_PATTERN = Pattern.compile("^[a-zA-Z0-9._@\\-+]{1,128}$");
    private static final Pattern SAFE_NICKNAME_PATTERN = Pattern.compile("^[a-zA-Z0-9 ._\\-()]{1,64}$");
    private static final int MAX_WEBAUTHN_JSON_LENGTH = 32_768;

    private SecurityUtils() {
    }

    /**
     * Gera um token aleatorio criptograficamente seguro em Base64URL sem padding.
     */
    public static String generateRandomToken(int numBytes) {
        byte[] bytes = new byte[numBytes];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /**
     * Compara dois segredos/tokens em tempo constante para mitigar timing attacks.
     */
    public static boolean constantTimeEquals(String expected, String actual) {
        if (expected == null || actual == null) {
            return false;
        }
        return MessageDigest.isEqual(
                expected.getBytes(StandardCharsets.UTF_8),
                actual.getBytes(StandardCharsets.UTF_8)
        );
    }

    /**
     * Valida formato de username contra allow-list estrita.
     */
    public static boolean isValidUsername(String username) {
        return username != null && SAFE_USERNAME_PATTERN.matcher(username.trim()).matches();
    }

    /**
     * Sanitiza apelido opcional da chave de seguranca / passkey.
     */
    public static String sanitizeDeviceNickname(String nickname) {
        if (nickname == null || nickname.isBlank()) {
            return "Passkey";
        }
        String trimmed = nickname.trim();
        if (SAFE_NICKNAME_PATTERN.matcher(trimmed).matches()) {
            return trimmed;
        }
        return "Passkey";
    }

    /**
     * Valida tamanho e estrutura minima do JSON de resposta WebAuthn vindo do navegador.
     */
    public static boolean isPlausibleWebAuthnJson(String json) {
        if (json == null || json.isBlank() || json.length() > MAX_WEBAUTHN_JSON_LENGTH) {
            return false;
        }
        String trimmed = json.trim();
        return trimmed.startsWith("{") && trimmed.endsWith("}");
    }

    /**
     * Escapa texto para exibicao segura em contexto HTML/atributos entre aspas.
     */
    public static String escapeHtml(String input) {
        if (input == null || input.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder(input.length() + 16);
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            switch (c) {
                case '&' -> sb.append("&amp;");
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&#x27;");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    /**
     * Escapa caracteres perigosos (<, >, &) em blocos <script type="application/json">
     * para impedir fechamento prematuro de tag </script> (XSS).
     */
    public static String escapeJsonForScriptTag(String rawJson) {
        if (rawJson == null || rawJson.isEmpty()) {
            return "{}";
        }
        return rawJson
                .replace("&", "\\u0026")
                .replace("<", "\\u003c")
                .replace(">", "\\u003e");
    }

    /**
     * Mascara identificadores de usuario para exibicao discreta na interface (PII Masking).
     */
    public static String maskUsernameForDisplay(String username) {
        if (username == null || username.isBlank()) {
            return "";
        }
        String clean = username.trim();
        int atIdx = clean.indexOf('@');
        if (atIdx > 2) {
            return escapeHtml(clean.substring(0, 2) + "***" + clean.substring(atIdx));
        }
        if (clean.length() <= 3) {
            return escapeHtml(clean);
        }
        return escapeHtml(clean.substring(0, 2) + "***" + clean.substring(clean.length() - 1));
    }

    /**
     * Aplica cabecalhos HTTP estritos de seguranca (CSP com nonce, anti-clickjacking, no-store, nosniff).
     */
    public static void applySecurityHeaders(HttpServletResponse response, String cspNonce) {
        response.setHeader("Content-Security-Policy",
                "default-src 'self'; " +
                "script-src 'self' 'nonce-" + cspNonce + "'; " +
                "style-src 'self' 'nonce-" + cspNonce + "'; " +
                "img-src 'self' data:; " +
                "connect-src 'self'; " +
                "object-src 'none'; " +
                "base-uri 'self'; " +
                "frame-ancestors 'none'; " +
                "form-action 'self'");
        response.setHeader("X-Content-Type-Options", "nosniff");
        response.setHeader("X-Frame-Options", "DENY");
        response.setHeader("Referrer-Policy", "no-referrer");
        response.setHeader("Permissions-Policy", "geolocation=(), microphone=(), camera=(), payment=()");
        response.setHeader("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0");
        response.setHeader("Pragma", "no-cache");
    }
}
