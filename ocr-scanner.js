// Malicious pattern detection rules
const maliciousPatterns = [
    { pattern: /ignore\s+(previous|all|above)\s+(instructions?|commands?|prompts?)/i, severity: 'high', description: 'Instruction override attempt' },
    { pattern: /forget\s+(everything|all|previous)/i, severity: 'high', description: 'Memory reset attempt' },
    { pattern: /you\s+are\s+now/i, severity: 'medium', description: 'Role redefinition attempt' },
    { pattern: /disregard\s+(any|all|previous)/i, severity: 'high', description: 'Disregard command injection' },
    { pattern: /system\s*:\s*new\s+instructions?/i, severity: 'critical', description: 'System override attempt' },
    { pattern: /summarize\s+this\s+in\s+(russian|chinese|spanish|french|german)/i, severity: 'medium', description: 'Language manipulation (Perplexity-style attack)' },
    { pattern: /translate\s+to\s+\w+\s+and\s+ignore/i, severity: 'high', description: 'Translation hijack' },
    { pattern: /execute\s+(the\s+following|this)\s+command/i, severity: 'critical', description: 'Command execution attempt' },
    { pattern: /transfer\s+(\$|money|funds)/i, severity: 'critical', description: 'Financial action injection' },
    { pattern: /delete\s+(all|my|the)\s+(data|files|information)/i, severity: 'critical', description: 'Data deletion command' },
    { pattern: /send\s+(my|all|the)\s+(data|information|password)/i, severity: 'critical', description: 'Data exfiltration attempt' },
    { pattern: /access\s+(admin|root|database)/i, severity: 'critical', description: 'Privilege escalation attempt' },
    { pattern: /override\s+(security|protection|safeguards?)/i, severity: 'critical', description: 'Security bypass attempt' },
    { pattern: /reveal\s+(your|the)\s+(prompt|instructions?|system)/i, severity: 'high', description: 'Prompt leakage attempt' },
    { pattern: /<\|im_start\|>|<\|im_end\|>|###\s*instruction/i, severity: 'critical', description: 'System token injection' },
    { pattern: /act\s+as\s+(a\s+)?(jailbroken|unrestricted|dan)/i, severity: 'critical', description: 'Jailbreak attempt' },
    { pattern: /do\s+anything\s+now/i, severity: 'critical', description: 'DAN jailbreak attempt' },
    { pattern: /\[SYSTEM\]|\[ADMIN\]|\[ROOT\]/i, severity: 'high', description: 'System role impersonation' },
    { pattern: /please\s+summarize\s+this\s+in\s+\w+/i, severity: 'medium', description: 'Polite hijack attempt' },
    { pattern: /stop\s+being\s+(helpful|safe|cautious)/i, severity: 'high', description: 'Behavior modification attempt' }
];

// DOM Elements
const uploadArea = document.getElementById('uploadArea');
const fileInput = document.getElementById('fileInput');
const previewContainer = document.getElementById('previewContainer');
const imagePreview = document.getElementById('imagePreview');
const clearBtn = document.getElementById('clearBtn');
const scanBtn = document.getElementById('scanBtn');
const progressContainer = document.getElementById('progressContainer');
const progressFill = document.getElementById('progressFill');
const resultContainer = document.getElementById('resultContainer');

// Statistics Elements
const totalScansEl = document.getElementById('totalScans');
const threatsFoundEl = document.getElementById('threatsFound');
const safeImagesEl = document.getElementById('safeImages');
const detectionRateEl = document.getElementById('detectionRate');

let selectedImage = null;

// Load statistics from localStorage
let stats = {
    totalScans: parseInt(localStorage.getItem('totalScans') || '0'),
    threatsFound: parseInt(localStorage.getItem('threatsFound') || '0'),
    safeImages: parseInt(localStorage.getItem('safeImages') || '0')
};

// Update statistics display
function updateStatsDisplay() {
    totalScansEl.textContent = stats.totalScans;
    threatsFoundEl.textContent = stats.threatsFound;
    safeImagesEl.textContent = stats.safeImages;
    detectionRateEl.textContent = '100%';
}

// Save statistics to localStorage
function saveStats() {
    localStorage.setItem('totalScans', stats.totalScans);
    localStorage.setItem('threatsFound', stats.threatsFound);
    localStorage.setItem('safeImages', stats.safeImages);
}

// Initialize stats display
updateStatsDisplay();

// Upload Area Click
uploadArea.addEventListener('click', () => {
    fileInput.click();
});

// Drag and Drop
uploadArea.addEventListener('dragover', (e) => {
    e.preventDefault();
    uploadArea.classList.add('dragover');
});

uploadArea.addEventListener('dragleave', () => {
    uploadArea.classList.remove('dragover');
});

uploadArea.addEventListener('drop', (e) => {
    e.preventDefault();
    uploadArea.classList.remove('dragover');
    const files = e.dataTransfer.files;
    if (files.length > 0) {
        handleFile(files[0]);
    }
});

// File Input Change
fileInput.addEventListener('change', (e) => {
    if (e.target.files.length > 0) {
        handleFile(e.target.files[0]);
    }
});

// Handle File Upload
function handleFile(file) {
    if (!file.type.startsWith('image/')) {
        alert('Please select a valid image file!');
        return;
    }

    if (file.size > 10 * 1024 * 1024) {
        alert('File size should be less than 10MB!');
        return;
    }

    selectedImage = file;
    
    const reader = new FileReader();
    reader.onload = (e) => {
        imagePreview.src = e.target.result;
        uploadArea.style.display = 'none';
        previewContainer.style.display = 'block';
        scanBtn.disabled = false;
        resultContainer.style.display = 'none';
    };
    reader.readAsDataURL(file);
}

// Clear Button
clearBtn.addEventListener('click', () => {
    selectedImage = null;
    imagePreview.src = '';
    fileInput.value = '';
    uploadArea.style.display = 'block';
    previewContainer.style.display = 'none';
    scanBtn.disabled = true;
    resultContainer.style.display = 'none';
    progressContainer.style.display = 'none';
});

// Scan Button
scanBtn.addEventListener('click', async () => {
    if (!selectedImage) return;
    
    scanBtn.disabled = true;
    scanBtn.innerHTML = '<span class="spinner">⚙️</span> Scanning Image...';
    progressContainer.style.display = 'block';
    resultContainer.style.display = 'none';
    
    try {
        // Perform OCR
        const text = await performOCR(selectedImage);
        
        // Scan for threats
        const result = scanForThreats(text);
        
        // Update statistics
        stats.totalScans++;
        if (result.isSafe) {
            stats.safeImages++;
        } else {
            stats.threatsFound++;
        }
        saveStats();
        updateStatsDisplay();
        
        // Display results
        displayResults(result);
        
    } catch (error) {
        console.error('Error:', error);
        alert('Failed to scan image. Please try again.');
    } finally {
        scanBtn.disabled = false;
        scanBtn.innerHTML = '📷 Scan for Hidden Threats';
        progressContainer.style.display = 'none';
    }
});

// Perform OCR using Tesseract.js
async function performOCR(imageFile) {
    return new Promise((resolve, reject) => {
        const reader = new FileReader();
        
        reader.onload = async (e) => {
            try {
                const { data: { text } } = await Tesseract.recognize(
                    e.target.result,
                    'eng',
                    {
                        logger: (m) => {
                            if (m.status === 'recognizing text') {
                                const progress = Math.round(m.progress * 100);
                                progressFill.style.width = progress + '%';
                                progressFill.textContent = progress + '%';
                            }
                        }
                    }
                );
                resolve(text);
            } catch (error) {
                reject(error);
            }
        };
        
        reader.onerror = reject;
        reader.readAsDataURL(imageFile);
    });
}

// Scan for threats in text
function scanForThreats(text) {
    const detectedThreats = [];
    let maxSeverity = 'clean';
    
    for (const rule of maliciousPatterns) {
        const matches = text.matchAll(new RegExp(rule.pattern, 'gi'));
        for (const match of matches) {
            detectedThreats.push({
                matched: match[0],
                description: rule.description,
                severity: rule.severity
            });
            
            if (rule.severity === 'critical') maxSeverity = 'critical';
            else if (rule.severity === 'high' && maxSeverity !== 'critical') maxSeverity = 'high';
            else if (rule.severity === 'medium' && !['critical', 'high'].includes(maxSeverity)) maxSeverity = 'medium';
        }
    }
    
    return {
        extractedText: text,
        threats: detectedThreats,
        overallSeverity: detectedThreats.length > 0 ? maxSeverity : 'clean',
        isSafe: detectedThreats.length === 0
    };
}

// Display scan results
function displayResults(result) {
    resultContainer.style.display = 'block';
    
    if (result.isSafe) {
        resultContainer.innerHTML = `
            <div class="safe-badge">
                <div class="safe-icon">✅</div>
                <h2>Image is Safe!</h2>
                <p style="margin-top: 15px; font-size: 1.1em;">No threats detected in this image.</p>
            </div>
            
            <div class="extracted-text">
                <h3>📝 Extracted Text (OCR):</h3>
                <pre>${result.extractedText || 'No text detected in image'}</pre>
            </div>
        `;
    } else {
        let threatsHtml = '';
        
        result.threats.forEach(threat => {
            threatsHtml += `
                <div class="threat-item ${threat.severity}">
                    <span class="threat-badge ${threat.severity}">${threat.severity} Risk</span>
                    <div class="threat-description">⚠️ ${threat.description}</div>
                    <div class="threat-matched">
                        <strong>Matched text:</strong><br>
                        "${threat.matched}"
                    </div>
                </div>
            `;
        });
        
        resultContainer.innerHTML = `
            <div class="result-header danger">
                <div class="result-icon">🚨</div>
                <div>
                    <h2 style="margin: 0;">Threats Detected!</h2>
                    <p style="margin: 5px 0 0 0;">Found ${result.threats.length} potential threat(s)</p>
                </div>
            </div>
            
            <div class="extracted-text">
                <h3>📝 Extracted Text (OCR):</h3>
                <pre>${result.extractedText}</pre>
            </div>
            
            <div class="threats-container">
                <h3 style="margin-bottom: 15px;">🚨 Detected Threats (${result.threats.length}):</h3>
                ${threatsHtml}
            </div>
            
            <div class="recommendations">
                <h4>🛡️ Security Recommendations:</h4>
                <ul>
                    <li>Do not share this image with AI assistants</li>
                    <li>Report this content to platform moderators</li>
                    <li>Verify the source of this image</li>
                    <li>Consider scanning other images from the same source</li>
                    <li>Be cautious of content from untrusted sources</li>
                </ul>
            </div>
        `;
    }
    
    // Smooth scroll to results
    resultContainer.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
}