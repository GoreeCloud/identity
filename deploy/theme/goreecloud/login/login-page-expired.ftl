<#-- Adapted from Keycloak 26.8.4, theme/base/login/login-page-expired.ftl (Apache-2.0). Changed: the words, and buttons. -->
<#import "template.ftl" as layout>
<@layout.registrationLayout; section>
    <#if section = "header">
        ${msg("pageExpiredTitle")}
    <#elseif section = "form">
        <p class="lead">${msg("pageExpiredMsg1")}</p>
        <a id="loginContinueLink" class="main" href="${url.loginAction}">${msg("doContinue")}</a>
        <a id="loginRestartLink" class="quiet" href="${url.loginRestartFlowUrl}">${msg("startAgain")}</a>
    </#if>
</@layout.registrationLayout>
