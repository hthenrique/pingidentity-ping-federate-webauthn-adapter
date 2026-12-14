(function () {
    "use strict";

    var mode = document.body.getAttribute("data-ceremony-mode") || "identify";
    var form = document.getElementById("webauthn-form");
    var actionInput = document.getElementById("pf-action");
    var credentialInput = document.getElementById("pf-credential");
    var statusBox = document.getElementById("client-status");
    var serverErrorBox = document.getElementById("server-error");

    function setStatus(message, isError) {
        if (serverErrorBox) {
            serverErrorBox.classList.remove("visible");
        }
        statusBox.textContent = message;
        statusBox.classList.remove("info", "error");
        statusBox.classList.add("visible", isError ? "error" : "info");
    }

    function submitAction(actionName) {
        actionInput.value = actionName;
        form.submit();
    }

    function base64UrlToUint8Array(base64Url) {
        var padding = "=".repeat((4 - (base64Url.length % 4)) % 4);
        var base64 = (base64Url + padding).replace(/-/g, "+").replace(/_/g, "/");
        var rawData = window.atob(base64);
        var outputArray = new Uint8Array(rawData.length);
        for (var i = 0; i < rawData.length; ++i) {
            outputArray[i] = rawData.charCodeAt(i);
        }
        return outputArray;
    }

    function bufferToBase64Url(buffer) {
        if (!buffer) {
            return null;
        }
        var bytes = new Uint8Array(buffer);
        var binary = "";
        for (var i = 0; i < bytes.byteLength; i++) {
            binary += String.fromCharCode(bytes[i]);
        }
        return window.btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
    }

    function parseOptionsPayload() {
        var el = document.getElementById("webauthn-options");
        if (!el || !el.textContent) {
            return null;
        }
        return JSON.parse(el.textContent);
    }

    function prepareCreateOptions(wrapper) {
        var pk = wrapper.publicKey ? wrapper.publicKey : wrapper;
        if (window.PublicKeyCredential && typeof window.PublicKeyCredential.parseCreationOptionsFromJSON === "function") {
            return { publicKey: window.PublicKeyCredential.parseCreationOptionsFromJSON(pk) };
        }
        pk.challenge = base64UrlToUint8Array(pk.challenge);
        if (pk.user && typeof pk.user.id === "string") {
            pk.user.id = base64UrlToUint8Array(pk.user.id);
        }
        if (Array.isArray(pk.excludeCredentials)) {
            pk.excludeCredentials = pk.excludeCredentials.map(function (item) {
                var copy = Object.assign({}, item);
                if (typeof copy.id === "string") {
                    copy.id = base64UrlToUint8Array(copy.id);
                }
                return copy;
            });
        }
        return { publicKey: pk };
    }

    function prepareGetOptions(wrapper) {
        var pk = wrapper.publicKey ? wrapper.publicKey : wrapper;
        if (window.PublicKeyCredential && typeof window.PublicKeyCredential.parseRequestOptionsFromJSON === "function") {
            return { publicKey: window.PublicKeyCredential.parseRequestOptionsFromJSON(pk) };
        }
        pk.challenge = base64UrlToUint8Array(pk.challenge);
        if (Array.isArray(pk.allowCredentials)) {
            pk.allowCredentials = pk.allowCredentials.map(function (item) {
                var copy = Object.assign({}, item);
                if (typeof copy.id === "string") {
                    copy.id = base64UrlToUint8Array(copy.id);
                }
                return copy;
            });
        }
        return { publicKey: pk };
    }

    function serializeCredential(cred) {
        if (typeof cred.toJSON === "function") {
            return JSON.stringify(cred.toJSON());
        }
        var resp = cred.response;
        var serializedResponse = {
            clientDataJSON: bufferToBase64Url(resp.clientDataJSON)
        };
        if (resp.attestationObject) {
            serializedResponse.attestationObject = bufferToBase64Url(resp.attestationObject);
            if (typeof resp.getTransports === "function") {
                serializedResponse.transports = resp.getTransports();
            }
        }
        if (resp.authenticatorData) {
            serializedResponse.authenticatorData = bufferToBase64Url(resp.authenticatorData);
        }
        if (resp.signature) {
            serializedResponse.signature = bufferToBase64Url(resp.signature);
        }
        if (resp.userHandle) {
            serializedResponse.userHandle = bufferToBase64Url(resp.userHandle);
        }
        return JSON.stringify({
            id: cred.id,
            rawId: bufferToBase64Url(cred.rawId),
            type: cred.type,
            authenticatorAttachment: cred.authenticatorAttachment || undefined,
            response: serializedResponse,
            clientExtensionResults: typeof cred.getClientExtensionResults === "function"
                ? cred.getClientExtensionResults()
                : {}
        });
    }

    async function runCeremony() {
        if (!window.PublicKeyCredential || !navigator.credentials) {
            setStatus("Este navegador ou contexto não suporta WebAuthn (verifique se está acessando via HTTPS).", true);
            return;
        }

        var triggerBtn = document.getElementById("btn-trigger-webauthn");
        if (triggerBtn) {
            triggerBtn.disabled = true;
        }

        try {
            var rawWrapper = parseOptionsPayload();
            if (!rawWrapper) {
                setStatus("Opções de desafio WebAuthn ausentes.", true);
                return;
            }

            if (mode === "register") {
                setStatus("Aguardando confirmação no seu dispositivo ou chave de segurança...", false);
                var createOpts = prepareCreateOptions(rawWrapper);
                var createdCred = await navigator.credentials.create(createOpts);
                credentialInput.value = serializeCredential(createdCred);
                submitAction("finish_register");
            } else if (mode === "authenticate") {
                setStatus("Aguardando verificação da Passkey / chave de segurança...", false);
                var getOpts = prepareGetOptions(rawWrapper);
                var assertedCred = await navigator.credentials.get(getOpts);
                credentialInput.value = serializeCredential(assertedCred);
                submitAction("finish_assert");
            }
        } catch (err) {
            if (triggerBtn) {
                triggerBtn.disabled = false;
            }
            var msg = (err && err.name === "NotAllowedError")
                ? "Operação cancelada ou tempo esgotado no autenticador. Clique no botão para tentar novamente."
                : "Não foi possível comunicar com o autenticador FIDO2 neste domínio HTTPS.";
            setStatus(msg, true);
        }
    }

    var cancelBtn = document.getElementById("btn-cancel");
    if (cancelBtn) {
        cancelBtn.addEventListener("click", function () {
            submitAction("cancel");
        });
    }

    var submitUserBtn = document.getElementById("btn-submit-user");
    if (submitUserBtn) {
        submitUserBtn.addEventListener("click", function () {
            submitAction("submit_username");
        });
    }

    var usernameInput = document.getElementById("pf-username");
    if (usernameInput) {
        usernameInput.addEventListener("keydown", function (ev) {
            if (ev.key === "Enter") {
                ev.preventDefault();
                submitAction("submit_username");
            }
        });
    }

    var addKeyBtn = document.getElementById("btn-add-key");
    if (addKeyBtn) {
        addKeyBtn.addEventListener("click", function () {
            submitAction("start_register");
        });
    }

    var clearCredsBtn = document.getElementById("btn-clear-credentials");
    if (clearCredsBtn) {
        clearCredsBtn.addEventListener("click", function () {
            if (window.confirm("Tem certeza que deseja remover as Passkeys cadastradas deste usuário?")) {
                submitAction("clear_credentials");
            }
        });
    }

    var triggerWebAuthnBtn = document.getElementById("btn-trigger-webauthn");
    if (triggerWebAuthnBtn) {
        triggerWebAuthnBtn.addEventListener("click", function () {
            runCeremony();
        });
    }

    if (mode === "authenticate") {
        window.addEventListener("load", function () {
            runCeremony();
        });
    }
})();
