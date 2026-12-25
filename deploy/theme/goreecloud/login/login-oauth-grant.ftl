<#-- Adapted from Keycloak 26.8.4, theme/base/login/login-oauth-grant.ftl (Apache-2.0). Changed: the layout and the words. -->
<#import "template.ftl" as layout>
<#assign app = (client.name?has_content)?then(client.name, client.clientId)>
<@layout.registrationLayout displayMessage=false; section>
    <#if section = "header">
        ${msg("approveTitle", app, client.attributes["approval.service"]!realm.displayName!'')}
    <#elseif section = "form">
        <div id="kc-oauth">
            <ul class="choices grants">
                <#list oauth.clientScopesRequested as scope>
                    <#-- How long it stays signed in is said below, in words that name the time. -->
                    <#if scope.consentScreenText != r"${offlineAccessScopeConsentText}">
                        <#assign parts = advancedMsg(scope.consentScreenText)?split("|")>
                        <li><strong>${parts[0]}</strong><#if parts[1]??><span>${parts[1]}</span></#if></li>
                    </#if>
                </#list>
            </ul>
            <#if client.attributes["approval.stays"]??><p class="lead">${msg("approveStays", app, client.attributes["approval.stays"])}</p></#if>
            <form action="${url.oauthAction}" method="POST">
                <input type="hidden" name="session_code" value="${oauth.code}">
                <button class="main" name="accept" id="kc-login" type="submit" value="yes">${msg("approveYes")}</button>
                <button class="quiet" name="cancel" id="kc-cancel" type="submit" value="no">${msg("approveNo")}</button>
            </form>
        </div>
        <p class="help">${msg("approveUnsure", app)}</p>
    </#if>
</@layout.registrationLayout>
