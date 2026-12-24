<#-- Adapted from Keycloak 26.8.4, theme/keycloak.v2/login/webauthn-register.ftl (Apache-2.0).
     Changed: the words, a first suggestion for the device's name, and help when nothing answers. -->
<#import "template.ftl" as layout>
<#import "password-commons.ftl" as passwordCommons>
<#import "buttons.ftl" as buttons>
<#import "passkeys.ftl" as passkeys>
<@layout.registrationLayout bodyClass="setup" displayMessage=(message?has_content && message.type != 'warning'); section>
    <#if section = "step">
        <#if !isAppInitiatedAction?has_content><p class="step">${msg("setupStep", "2")}</p></#if>
    <#elseif section = "header">
        ${msg("webauthn-registration-title")}
    <#elseif section = "form">
        <p class="lead">${msg("passkeyLead")}</p>
        <form id="register" class="${properties.kcFormClass!}" action="${url.loginAction}" method="post">
            <input type="hidden" id="clientDataJSON" name="clientDataJSON"/>
            <input type="hidden" id="attestationObject" name="attestationObject"/>
            <input type="hidden" id="publicKeyCredentialId" name="publicKeyCredentialId"/>
            <input type="hidden" id="authenticatorLabel" name="authenticatorLabel"/>
            <input type="hidden" id="transports" name="transports"/>
            <input type="hidden" id="authenticatorAttachment" name="authenticatorAttachment"/>
            <input type="hidden" id="error" name="error"/>
            <#if isAppInitiatedAction?has_content><@passwordCommons.logoutOtherSessions/></#if>
        </form>
        <button id="registerWebAuthn" type="button" class="main passkey"><@passkeys.glyph/>${msg("doRegisterSecurityKey")}</button>
        <div role="status">
            <div id="noAnswer" class="again" hidden>
                <p>${msg("passkeyNoAnswer")}</p>
                <button id="askAgain" type="button" class="main">${msg("doTryAgain")}</button>
            </div>
        </div>
        <#if !isSetRetry?has_content && isAppInitiatedAction?has_content>
            <form action="${url.loginAction}" id="kc-webauthn-settings-form" method="post">
                <button type="submit" class="quiet" id="cancelWebAuthnAIA" name="cancel-aia" value="true">${msg("doCancel")}</button>
            </form>
        </#if>
        <script type="module">
            <#outputformat "JavaScript">
            import { registerByWebAuthn } from "${url.resourcesPath}/js/webauthnRegister.js";
            const kinds = ["iPhone", "iPad", "Android", "Windows", "CrOS", "Mac", "Linux"];
            const kind = kinds.find((name) => navigator.userAgent.includes(name));
            // Some password apps save the passkey but never tell the browser. The engine would wait in silence.
            // While the person is busy in such an app, this page has no focus, and the time starts again.
            const watch = () => {
                let quiet = 0;
                const timer = setInterval(() => {
                    quiet = document.hasFocus() ? quiet + 1 : 0;
                    if (quiet < 12) return;
                    clearInterval(timer);
                    // The first button works only once. An answer that still comes is used all the same.
                    document.getElementById("registerWebAuthn").hidden = true;
                    document.getElementById("noAnswer").hidden = false;
                }, 1000);
                document.getElementById("register").addEventListener("submit", () => clearInterval(timer));
            };
            document.getElementById("askAgain").addEventListener("click", () => location.reload());
            document.getElementById("registerWebAuthn").addEventListener("click", () => {
                watch();
                registerByWebAuthn({
                    challenge : ${challenge?c},
                    userid : ${userid?c},
                    username : ${username?c},
                    signatureAlgorithms : [<#list signatureAlgorithms as sigAlg>${sigAlg?c},</#list>],
                    rpEntityName : ${rpEntityName?c},
                    rpId : ${rpId?c},
                    attestationConveyancePreference : ${attestationConveyancePreference?c},
                    authenticatorAttachment : ${authenticatorAttachment?c},
                    requireResidentKey : ${requireResidentKey?c},
                    residentKey : ${residentKey?c},
                    userVerificationRequirement : ${userVerificationRequirement?c},
                    createTimeout : ${createTimeout?c},
                    excludeCredentialIds : ${excludeCredentialIds?c},
                    initLabel : { Mac: "Mac", CrOS: "Chromebook", Windows: "Windows computer", Linux: "Linux computer", Android: "Android phone" }[kind] ?? kind ?? ${msg("webauthn-registration-init-label")?c},
                    initLabelPrompt : ${msg("webauthn-registration-init-label-prompt")?c},
                    errmsg : ${msg("webauthn-unsupported-browser-text")?c}
                });
            }, { once: true });
            </#outputformat>
        </script>
    </#if>
</@layout.registrationLayout>
