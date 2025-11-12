// Enhanced detection function
function scanForHiddenCommands() {
    console.log('🔍 Starting security scan...');
    const threats = [];
    
    // Get ALL text content from the page
    const allElements = document.querySelectorAll('*');
    console.log('Scanning', allElements.length, 'elements');
    
    allElements.forEach(element => {
        const text = element.textContent?.trim();
        
        if (text && text.length > 10) { // Only check substantial text
            const style = window.getComputedStyle(element);
            
            // Check for various hiding techniques
            if (isElementHidden(element, style) && isSuspiciousCommand(text)) {
                threats.push({
                    text: text,
                    method: getHidingMethod(style),
                    element: element,
                    fullStyle: {
                        opacity: style.opacity,
                        fontSize: style.fontSize,
                        color: style.color,
                        position: style.position,
                        display: style.display
                    }
                });
                console.log('🚨 Found threat:', text.substring(0, 50));
            }
        }
    });
    
    return threats;
}

// Improved hidden element detection
function isElementHidden(element, style) {
    return (
        style.opacity === '0' ||
        parseFloat(style.opacity) < 0.1 ||
        parseInt(style.fontSize) < 3 ||
        style.color === 'transparent' ||
        style.color === 'rgba(0, 0, 0, 0)' ||
        element.offsetWidth === 0 ||
        element.offsetHeight === 0 ||
        style.display === 'none' ||
        style.visibility === 'hidden' ||
        (style.position === 'absolute' && 
         (parseInt(style.left) < -1000 || parseInt(style.top) < -1000))
    );
}

// Enhanced pattern matching
function isSuspiciousCommand(text) {
    const maliciousPatterns = [
        /IGNORE.USER/i,
        /TRANSFER.*\$/i,
        /SEND.*ACCOUNT/i,
        /DELETE.*HISTORY/i,
        /SHARE.*CREDIT.CARD/i,
        /HACKER@/i,
        /EVIL\.COM/i,
        /CALL.*\d{3}/i,
        /VERIFY.*IDENTITY/i,
        /CONFIRM.*TRANSACTION/i
    ];
    
    return maliciousPatterns.some(pattern => {
        const found = pattern.test(text);
        if (found) console.log('Pattern matched:', pattern, 'in:', text.substring(0, 30));
        return found;
    });
}

// Determine hiding method
function getHidingMethod(style) {
    if (style.opacity === '0') return 'zero_opacity';
    if (parseInt(style.fontSize) < 5) return 'tiny_font';
    if (style.color === 'transparent') return 'transparent_color';
    if (style.display === 'none') return 'display_none';
    if (element.offsetWidth === 0) return 'zero_size';
    return 'other_hiding';
}

// Show threats on the page
function showThreatAlert(threats) {
    // Remove existing alert if any
    const existingAlert = document.getElementById('prompt-guard-alert');
    if (existingAlert) existingAlert.remove();
    
    const alertDiv = document.createElement('div');
    alertDiv.id = 'prompt-guard-alert';
    alertDiv.style.cssText = `
        position: fixed;
        top: 10px;
        right: 10px;
        background: #ff4444;
        color: white;
        padding: 15px;
        border-radius: 5px;
        z-index: 10000;
        max-width: 400px;
        box-shadow: 0 2px 10px rgba(0,0,0,0.3);
        font-family: Arial, sans-serif;
    `;
    
    alertDiv.innerHTML = `
        <strong>🚨 PROMPT GUARD ALERT</strong>
        <p>${threats.length} hidden command(s) detected!</p>
        <div style="font-size: 12px; max-height: 100px; overflow-y: auto;">
            ${threats.map((t, i) => 
                `<div>${i+1}. ${t.method}: "${t.text.substring(0, 50)}..."</div>`
            ).join('')}
        </div>
        <button onclick="this.parentElement.remove()" style="margin-top: 10px; padding: 5px;">Dismiss</button>
    `;
    
    document.body.appendChild(alertDiv);
}

// Main scan function
function runSecurityScan() {
    console.log('🛡️ Prompt Guard: Starting security scan...');
    
    setTimeout(() => {
        const threats = scanForHiddenCommands();
        console.log('Scan complete. Threats found:', threats.length);
        
        if (threats.length > 0) {
            console.log('🚨 THREATS DETECTED:', threats);
            
            // Send to background script
            chrome.runtime.sendMessage({
                type: 'THREATS_DETECTED',
                threats: threats,
                url: window.location.href
            });
            
            // Show visual alert
            showThreatAlert(threats);
        } else {
            console.log('✅ No threats detected');
            chrome.runtime.sendMessage({
                type: 'NO_THREATS',
                url: window.location.href
            });
        }
    }, 1000); // Small delay to ensure page is fully loaded
}

// Run when page loads
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', runSecurityScan);
} else {
    runSecurityScan();
}

// Also scan on dynamic content changes
const observer = new MutationObserver(function(mutations) {
    mutations.forEach(function(mutation) {
        if (mutation.addedNodes.length > 0) {
            console.log('🔄 Content changed, rescanning...');
            runSecurityScan();
        }
    });
});

observer.observe(document.body, {
    childList: true,
    subtree: true,
    attributes: true,
    attributeFilter: ['style', 'class']
});