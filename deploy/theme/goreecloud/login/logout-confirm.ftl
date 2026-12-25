<#-- Adapted from Keycloak 26.8.4, theme/base/login/logout-confirm.ftl (Apache-2.0). Changed: the button has its normal place for the keyboard, and there is a way back. -->
<#import "template.ftl" as layout>
<@layout.registrationLayout; section>
    <#if section = "header">
        ${msg("logoutConfirmTitle")}
    <#elseif section = "form">
        <div id="kc-logout-confirm">
            <p class="lead">${msg("logoutConfirmHeader")}</p>
            <form action="${url.logoutConfirmAction}" onsubmit="confirmLogout.disabled = true; return true;" method="POST">
                <input type="hidden" name="session_code" value="${logoutConfirm.code}">
                <input class="main" name="confirmLogout" id="kc-logout" type="submit" value="${msg("doLogout")}">
            </form>
            <#if !logoutConfirm.skipLink && (client.baseUrl)?has_content>
                <a class="quiet" href="${client.baseUrl}">${msg("backToApplication")}</a>
            <#else>
                <a class="quiet" href="/account/">${msg("staySignedIn")}</a>
            </#if>
        </div>
    </#if>
</@layout.registrationLayout>
