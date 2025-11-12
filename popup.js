// Scan when popup opens
document.addEventListener('DOMContentLoaded', () => {
    chrome.tabs.query({active: true, currentWindow: true}, (tabs) => {
        chrome.tabs.sendMessage(tabs[0].id, {action: 'getStatus'}, (response) => {
            if (response && response.threats > 0) {
                document.getElementById('status').innerHTML = 
                    `<span style="color: red; font-weight: bold;">
                    🚨 ${response.threats} THREATS FOUND!
                    </span>`;
            } else {
                document.getElementById('status').innerHTML = 
                    '<span style="color: green;">✅ No threats</span>';
            }
        });
    });
});

function scanNow() {
    chrome.tabs.query({active: true, currentWindow: true}, (tabs) => {
        chrome.tabs.reload(tabs[0].id);
    });
}