<#-- What somebody sees while the device waits for a finger and the app opens: the print lights up, and closes
     around that app once the passkey is accepted. It holds nothing up, see opening.js. The apps come from the reviewed list,
     see theme_apps in identity.py. My account is not among them: it greets people itself. -->
<#assign app = (properties["app." + client.clientId])!"">
<#macro scene>
<#local icon = app?keep_before(" "), name = app?keep_after(" ")>
<div id="opening" hidden data-again="${url.loginRestartFlowUrl}" data-app="${msg("openingApp", name)}" data-passkey="${msg("openingMoment")}. ${msg("openingPasskey")}" data-password="${msg("openingMoment")}. ${msg("openingPassword")}">
    <div class="stage" aria-hidden="true">
        <svg viewBox="12 8 104 104"><defs><clipPath id="gap"><path d="M0 0H128V68H0zM0 74H128V128H0z"/></clipPath></defs>
            <g class="resting" clip-path="url(#gap)"><path d="M24.5 84V60A39.5 39.5 0 0 1 103.5 60V92"/><path d="M40 104V60A24 24 0 0 1 88 60V98"/><path d="M64 106V60"/></g>
            <g class="lines" clip-path="url(#gap)"><#list [["M24.5 84V60", "leg a"], ["M103.5 92V60", "leg a"], ["M40 104V60", "leg b"], ["M88 98V60", "leg b"], ["M64 106V60", "leg c"], ["M24.5 60A39.5 39.5 0 0 1 66 20.55", "arc a"], ["M103.5 60A39.5 39.5 0 0 0 62 20.55", "arc a"], ["M40 60A24 24 0 0 1 65.5 36.05", "arc b"], ["M88 60A24 24 0 0 0 62.5 36.05", "arc b"]] as line><path class="${line[1]}" pathLength="1" d="${line[0]}"/></#list></g>
            <path class="ring" pathLength="1" d="M24.54 58.2A39.5 39.5 0 0 0 66 99.45"/><path class="ring" pathLength="1" d="M103.46 58.2A39.5 39.5 0 0 1 62 99.45"/>
            <g class="before"><path class="on" d="M24.5 68v-8a39.5 39.5 0 0 1 79 0v8M40 68v-8a24 24 0 0 1 48 0v8"/><path class="tip" d="M59.5 68v-8a4.5 4.5 0 0 1 9 0v8z"/><path d="M20 74h9v10a4.5 4.5 0 0 1-9 0zM35.5 74h9v30a4.5 4.5 0 0 1-9 0zM59.5 74h9v32a4.5 4.5 0 0 1-9 0zM83.5 74h9v24a4.5 4.5 0 0 1-9 0zM99 74h9v18a4.5 4.5 0 0 1-9 0z"/></g>
            <path class="beam" d="M14 60H114"/></svg>
        <img src="${icon?starts_with("/")?then(icon, url.resourcesPath + "/img/" + icon)}" alt="">
    </div>
    <div class="words" aria-hidden="true">
        <div class="asks"><strong>${msg("openingMoment")}</strong><span class="with-passkey">${msg("openingPasskey")}</span><span class="with-password">${msg("openingPassword")}</span></div>
        <div class="opens-it"><strong>${msg("openingApp", name)}</strong><span>${msg("openingItself")}</span></div>
    </div>
</div>
<p id="opening-said" role="status"></p>
<script type="module" src="${url.resourcesPath}/js/opening.js"></script>
</#macro>
