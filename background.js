chrome.runtime.onMessage.addListener((request, sender, sendResponse) => {
    if (request.action === 'threatsFound') {
        // Set red badge with threat count
        chrome.action.setBadgeText({
            text: request.count.toString(),
            tabId: sender.tab.id
        });
        chrome.action.setBadgeBackgroundColor({
            color: '#FF0000',
            tabId: sender.tab.id
        });
    }
});

// Listen for content script messages
chrome.runtime.onConnect.addListener((port) => {
    console.log('Connected to content script');
});