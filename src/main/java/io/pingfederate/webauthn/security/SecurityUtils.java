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
     * Usado pelo adapter para criar tokens CSRF e nonces CSP a cada tela renderizada pelo PingFederate.
     *
     * @param numBytes Quantidade de bytes aleatorios a gerar (ex.: 32 para CSRF, 24 para CSP nonce).
     * @return Token aleatorio codificado em Base64URL sem padding.
     */
    public static String generateRandomToken(int numBytes) {
        byte[] bytes = new byte[numBytes];
        SECURE_RANDOM.nextBytes(bytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    /**
     * Compara dois segredos/tokens em tempo constante para mitigar timing attacks.
     * Protege a validacao de CSRF nos postbacks de formulario do adapter dentro do PingFederate.
     *
     * @param expected Valor esperado armazenado no estado transacional do servidor.
     * @param actual Valor submetido na requisicao HTTP pelo navegador.
     * @return {@code true} se ambos nao forem nulos e forem identicos byte a byte.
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
     * Impede entradas malformadas antes de consultar o LDAP ou iniciar cerimonias WebAuthn no PingFederate.
     *
     * @param username Identificador de usuario recebido da tela ou politica encadeada.
     * @return {@code true} se corresponder ao padrao permitido (1 a 128 caracteres seguros).
     */
    public static boolean isValidUsername(String username) {
        return username != null && SAFE_USERNAME_PATTERN.matcher(username.trim()).matches();
    }

    /**
     * Sanitiza apelido opcional da chave de seguranca / passkey.
     * Garante que nomes de dispositivos gravados no PingDirectory nao contenham caracteres inseguros.
     *
     * @param nickname Apelido informado pelo usuario no formulario de registro (pode ser nulo/vazio).
     * @return Apelido sanitizado ou {@code "Passkey"} como fallback seguro.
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
     * Protege o parser FIDO2 do PingFederate contra payloads excessivos ou invalidos.
     *
     * @param json String JSON serializada pelo JavaScript a partir de {@code PublicKeyCredential}.
     * @return {@code true} se nao estiver vazia, respeitar o limite de 32 KB e iniciar/terminar com chaves.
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
     * Previne XSS ao injetar mensagens e parametros do PingFederate no template Velocity.
     *
     * @param input Texto bruto a ser renderizado no HTML.
     * @return Texto com caracteres especiais convertidos em entidades HTML (ou string vazia se nulo).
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
     * Permite embutir desafios FIDO2 com seguranca na pagina servida pelo PingFederate.
     *
     * @param rawJson JSON bruto gerado pelo motor Yubico para o desafio WebAuthn.
     * @return JSON seguro para insercao em tag {@code <script type="application/json">}.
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
     * Reduz exposicao de dados pessoais na tela de autenticacao WebAuthn do PingFederate.
     *
     * @param username Identificador completo do usuario (ex.: {@code user.0} ou e-mail).
     * @return Versao parcialmente mascarada e escapada para HTML.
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
     * Garante que as respostas WebAuthn do PingFederate bloqueiem scripts inline nao autorizados e framing.
     *
     * @param response Resposta HTTP do servlet onde os cabecalhos serao gravados.
     * @param cspNonce Nonce criptografico unico desta renderizacao para autorizar {@code <style>} e {@code <script>}.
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
