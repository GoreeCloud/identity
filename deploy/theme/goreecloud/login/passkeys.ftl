<#-- Adapted from Keycloak 26.8.4, theme/base/login/passkeys.ftl (Apache-2.0). Changed: a real button, the line under it, and help when nothing answers. -->
<#macro conditionalUIData>
    <#if enableWebAuthnConditionalUI?has_content>
        <form id="webauth" action="${url.loginAction}" method="post" hidden>
            <input type="hidden" id="clientDataJSON" name="clientDataJSON"/>
            <input type="hidden" id="authenticatorData" name="authenticatorData"/>
            <input type="hidden" id="signature" name="signature"/>
            <input type="hidden" id="credentialId" name="credentialId"/>
            <input type="hidden" id="userHandle" name="userHandle"/>
            <input type="hidden" id="error" name="error"/>
        </form>
        <#if authenticators??>
            <form id="authn_select" hidden>
                <#list authenticators.authenticators as authenticator>
                    <input type="hidden" name="authn_use_chk" value="${authenticator.credentialId}"/>
                </#list>
            </form>
        </#if>
        <script type="module">
           <#outputformat "JavaScript">
           import { authenticateByWebAuthn } from "${url.resourcesPath}/js/webauthnAuthenticate.js";
           import { initAuthenticate } from "${url.resourcesPath}/js/passkeysConditionalAuth.js";

           const args = {
               isUserIdentified : ${isUserIdentified},
               challenge : ${challenge?c},
               userVerification : ${userVerification?c},
               rpId : ${rpId?c},
               createTimeout : ${createTimeout?c},
               mediation : ${(mediation!'conditional')?c},
               authenticatorAttachment : ${authenticatorAttachment?c},
           };

           document.addEventListener("DOMContentLoaded", (event) => initAuthenticate({errmsg : ${msg("passkey-unsupported-browser-text")?c}, ...args}));
           document.getElementById("authenticateWebAuthnButton").addEventListener("click", () => {
               authenticateByWebAuthn({errmsg : ${msg("webauthn-unsupported-browser-text")?c}, ...args});
           }, { once: true });
           </#outputformat>
        </script>
        <@button/>
    </#if>
</#macro>

<#macro button>
    <button id="authenticateWebAuthnButton" type="button" class="main passkey"><@glyph/>${msg("webauthn-doAuthenticate")}</button>
    <p class="under">${msg("passkeyUses")}</p>
    <div role="status"><p id="noPasskey" class="notice error" hidden data-again="${url.loginRestartFlowUrl}">${msg("passkeyUnanswered")}</p></div>
    <script type="module" src="${url.resourcesPath}/js/unanswered.js?${properties.fresh!}"></script>
</#macro>

<#macro glyph>
<svg viewBox="14 14 100 100" width="26" height="26" aria-hidden="true"><g fill="none" stroke-width="10" stroke-linecap="round"><path d="M24.5 80V60A39.5 39.5 0 0 1 103.5 60V88"/><path d="M42 102V60A22 22 0 0 1 86 60V96"/><path d="M64 62V104"/></g></svg>
</#macro>
