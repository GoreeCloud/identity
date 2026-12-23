<#-- Adapted from Keycloak 26.8.4, theme/base/login/error.ftl (Apache-2.0). Changed: there is always a way to go on. -->
<#import "template.ftl" as layout>
<@layout.registrationLayout displayMessage=false; section>
    <#if section = "header">
        ${kcSanitize(msg("errorTitle"))?no_esc}
    <#elseif section = "form">
        <div id="kc-error-message">
            <p class="lead">${kcSanitize(message.summary)?no_esc}</p>
            <#if traceId??><p class="lead" id="traceId">${msg("traceIdSupportMessage", traceId)}</p></#if>
            <#if !skipLink?? && client?? && client.baseUrl?has_content>
                <a id="backToApplication" class="main" href="${client.baseUrl}">${msg("backToApplication")}</a>
            <#else>
                <a id="startAgain" class="main" href="/">${msg("startAgain")}</a>
            </#if>
        </div>
    </#if>
</@layout.registrationLayout>
