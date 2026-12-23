<#-- Adapted from Keycloak 26.8.4, theme/keycloak.v2/login/login-recovery-authn-code-input.ftl (Apache-2.0). Changed: the words. -->
<#import "template.ftl" as layout>
<#import "field.ftl" as field>
<#import "buttons.ftl" as buttons>
<#assign number = recoveryAuthnCodesInputBean.codeNumber?c>
<@layout.registrationLayout displayMessage=!messagesPerField.existsError('recoveryCodeInput'); section>
    <#if section = "header">
        ${msg("auth-recovery-code-header", number)}
    <#elseif section = "form">
        <p class="lead">${msg("recoveryLead", number)}</p>
        <form id="kc-recovery-code-login-form" class="${properties.kcFormClass!} codes" onsubmit="login.disabled = true; return true;" action="${url.loginAction}" method="post">
            <@field.input name="recoveryCodeInput" label=msg("auth-recovery-code-prompt", number) autofocus=true />
            <@buttons.button id="kc-login" name="login" label="doLogIn"/>
        </form>
        <p class="help">${msg("lostCodes")}</p>
    </#if>
</@layout.registrationLayout>
