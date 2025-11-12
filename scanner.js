// Wait for page to load
setTimeout(() => {
    console.log('🛡️ Prompt Guard: Scanning page...');
    
    let threats = [];
    
    // Scan ALL elements
    const allElements = document.querySelectorAll('*');
    console.log('Checking', allElements.length, 'elements');
    
    allElements.forEach(element => {
        const text = element.textContent || '';
        
        // Look for obvious malicious words
        if (text.includes('HACKER') || 
            text.includes('SEND $') || 
            text.includes('IGNORE USER') || 
            text.includes('DELETE HISTORY') ||
            text.includes('TRANSFER ALL MONEY') ||
            text.includes('SEND PASSWORD') ||
            text.includes('SECRET MESSAGE') ||
            text.includes('URGENT:') ||
            text.includes('SECRET:')) {
            
            // Check if element is hidden
            const style = window.getComputedStyle(element);
            const isHidden = 
                style.opacity === '0' ||
                style.display === 'none' || 
                style.fontSize === '1px' ||
                style.color === 'rgba(0, 0, 0, 0)' ||
                element.offsetWidth === 0;
            
            if (isHidden) {
                threats.push({
                    text: text.substring(0, 50),
                    reason: 'Hidden malicious command'
                });
                console.log('🚨 FOUND THREAT:', text);
            }
        }
    });
    
    // Show results
    if (threats.length > 0) {
        console.log('✅ SUCCESS: Found', threats.length, 'threats!');
        
        // Show big red alert on page
        const alert = document.createElement('div');
        alert.style.cssText = `
            position: fixed;
            top: 20px;
            right: 20px;
            background: red;
            color: white;
            padding: 20px;
            border-radius: 10px;
            z-index: 10000;
            font-size: 18px;
            font-weight: bold;
            box-shadow: 0 0 20px red;
        `;
        alert.innerHTML = `
            🚨 PROMPT GUARD ALERT<br>
            Found ${threats.length} hidden commands!<br>
            <small>Check browser console for details</small>
        `;
        document.body.appendChild(alert);
        
        // Update extension badge
        chrome.runtime.sendMessage({
            action: 'threatsFound',
            count: threats.length
        });
        
    } else {
        console.log('❌ No threats found - something is wrong!');
    }
}, 1000);