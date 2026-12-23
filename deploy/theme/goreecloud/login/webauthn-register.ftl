<#-- Adapted from Keycloak 26.8.4, theme/keycloak.v2/login/webauthn-register.ftl (Apache-2.0).
     Changed: the words, and a first suggestion for the device's name. -->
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
            document.getElementById("registerWebAuthn").addEventListener("click", () => {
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
