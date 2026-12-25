<#-- Adapted from Keycloak 26.8.4, theme/keycloak.v2/login/login-recovery-authn-code-config.ftl (Apache-2.0).
     Changed: the words, a shorter script, and an answer after "Copy". -->
<#import "template.ftl" as layout>
<#import "password-commons.ftl" as passwordCommons>
<@layout.registrationLayout step=(isAppInitiatedAction??)?then(0, 3) bodyClass="plain" displayMessage=(message?has_content && message.type != 'warning'); section>
    <#if section = "header">
        ${msg("recovery-code-config-header")}
    <#elseif section = "form">
        <p class="lead">${msg("recovery-code-config-warning-message")}</p>
        <ol id="kc-recovery-codes-list">
            <#list recoveryAuthnCodesConfigBean.generatedRecoveryAuthnCodesList as code>
                <li>${code[0..3]}-${code[4..7]}-${code[8..]}</li>
            </#list>
        </ol>
        <div class="row">
            <button id="printRecoveryCodes" class="small" type="button">${msg("recovery-codes-print")}</button>
            <button id="downloadRecoveryCodes" class="small" type="button">${msg("recovery-codes-download")}</button>
            <button id="copyRecoveryCodes" class="small" type="button" aria-live="polite">${msg("recovery-codes-copy")}</button>
        </div>
        <form action="${url.loginAction}" class="${properties.kcFormClass!}" id="kc-recovery-codes-settings-form" method="post">
            <input type="hidden" name="generatedRecoveryAuthnCodes" value="${recoveryAuthnCodesConfigBean.generatedRecoveryAuthnCodesAsString}" />
            <input type="hidden" name="generatedAt" value="${recoveryAuthnCodesConfigBean.generatedAt?c}" />
            <input type="hidden" id="userLabel" name="userLabel" value="${msg("recovery-codes-label-default")}" />
            <label class="check"><input type="checkbox" id="kcRecoveryCodesConfirmationCheck" name="kcRecoveryCodesConfirmationCheck"> <span>${msg("recovery-codes-confirmation-message")}</span></label>
            <#if isAppInitiatedAction??><@passwordCommons.logoutOtherSessions/></#if>
            <input type="submit" class="main" id="saveRecoveryAuthnCodesBtn" value="${msg("recovery-codes-action-complete")}" disabled />
            <#if isAppInitiatedAction??>
                <button type="submit" class="quiet" id="cancelRecoveryAuthnCodesBtn" name="cancel-aia" value="true">${msg("recovery-codes-action-cancel")}</button>
            </#if>
        </form>
        <script type="module">
            <#outputformat "JavaScript">
            const byId = (id) => document.getElementById(id);
            const confirmed = byId("kcRecoveryCodesConfirmationCheck"), save = byId("saveRecoveryAuthnCodesBtn");
            const update = () => { save.disabled = !confirmed.checked; };
            confirmed.addEventListener("change", update);
            byId("kc-recovery-codes-settings-form").addEventListener("submit", () => { try { sessionStorage.removeItem("identity-setup"); } catch { } });
            update();

            const codes = [...byId("kc-recovery-codes-list").children].map((item, i) => (i + 1) + ": " + item.textContent.trim());
            const text = () => [${msg("recovery-codes-download-file-header")?c}, location.host, "", ...codes, "",
                ${msg("recovery-codes-download-file-description")?c},
                ${msg("recovery-codes-download-file-date")?c} + " " + new Date().toLocaleDateString()].join("\r\n");

            byId("printRecoveryCodes").addEventListener("click", () => window.print());
            byId("downloadRecoveryCodes").addEventListener("click", () => {
                const link = document.createElement("a");
                link.href = "data:text/plain;charset=utf-8," + encodeURIComponent(text());
                link.download = "goreecloud-recovery-codes.txt";
                link.click();
            });
            byId("copyRecoveryCodes").addEventListener("click", async (event) => {
                await navigator.clipboard.writeText(text());
                event.target.textContent = ${msg("recovery-codes-copied")?c};
            });
            </#outputformat>
        </script>
    </#if>
</@layout.registrationLayout>
