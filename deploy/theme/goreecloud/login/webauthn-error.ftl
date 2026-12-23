<#-- Adapted from Keycloak 26.8.4, theme/keycloak.v2/login/webauthn-error.ftl (Apache-2.0).
     Changed: the form is visible by itself. The original relies on its style library to show a hidden form. -->
<#import "template.ftl" as layout>
<@layout.registrationLayout; section>
    <#if section = "header">
        ${msg("webauthn-error-title")}
    <#elseif section = "form">
        <form id="kc-error-credential-form" action="${url.loginAction}" method="post">
            <input type="hidden" id="executionValue" name="authenticationExecution" value="${execution}"/>
            <input type="hidden" id="isSetRetry" name="isSetRetry" value="retry"/>
            <button type="submit" class="main" id="kc-try-again" name="try-again">${msg("doTryAgain")}</button>
        </form>
        <#if isAppInitiatedAction??>
            <form action="${url.loginAction}" id="kc-webauthn-settings-form" method="post">
                <button type="submit" class="quiet" id="cancelWebAuthnAIA" name="cancel-aia" value="true">${msg("doCancel")}</button>
            </form>
        </#if>
    </#if>
</@layout.registrationLayout>
