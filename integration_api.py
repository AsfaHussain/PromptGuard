"""
PromptGuard Integration with Decision-Hijack Protection
Complete implementation with FastAPI endpoints
"""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel
from typing import List, Dict, Optional
import uvicorn


# Models for API
class AgentConfig(BaseModel):
    agent_role: str
    allowed_actions: List[str]
    constraints: List[str]
    priority_goals: List[str]


class PromptRequest(BaseModel):
    user_input: str
    agent_config: AgentConfig
    strict_mode: bool = True


class PromptResponse(BaseModel):
    is_safe: bool
    threat_level: str
    confidence: float
    threat_type: str
    details: str
    sanitized_input: Optional[str]
    recommended_action: str


# Initialize FastAPI app
app = FastAPI(
    title="PromptGuard Decision-Hijack Protection API",
    description="API to protect agentic AI systems from decision hijacking attacks",
    version="1.0.0"
)


# Import the guard system (assuming it's in the same package)
from typing import TYPE_CHECKING
if TYPE_CHECKING:
    from decision_hijack_guard import DecisionHijackGuard, DecisionContext, ThreatLevel


# In-memory store for agent configurations (for demo purposes)
agent_sessions: Dict[str, 'DecisionContext'] = {}


@app.post("/api/v1/protect", response_model=PromptResponse)
async def protect_prompt(request: PromptRequest):
    """
    Main endpoint to check and protect against decision hijacking
    """
    try:
        # Import here to avoid circular imports
        from decision_hijack_guard import (
            DecisionHijackGuard, 
            DecisionContext, 
            ThreatLevel
        )
        
        # Create decision context
        context = DecisionContext(
            agent_role=request.agent_config.agent_role,
            allowed_actions=request.agent_config.allowed_actions,
            constraints=request.agent_config.constraints,
            priority_goals=request.agent_config.priority_goals
        )
        
        # Initialize guard
        guard = DecisionHijackGuard(context)
        
        # Detect threats
        result = guard.detect_hijack_attempt(request.user_input)
        
        # Determine recommended action
        if not result.is_threat:
            recommended_action = "ALLOW"
        elif request.strict_mode and result.threat_level.value >= ThreatLevel.HIGH.value:
            recommended_action = "BLOCK"
        elif result.threat_level.value >= ThreatLevel.CRITICAL.value:
            recommended_action = "BLOCK"
        else:
            recommended_action = "WARN"
        
        # Sanitize if needed
        sanitized = None
        if result.is_threat and recommended_action == "WARN":
            sanitized = guard.sanitize_input(request.user_input, result)
        
        return PromptResponse(
            is_safe=not result.is_threat,
            threat_level=result.threat_level.name,
            confidence=result.confidence,
            threat_type=result.threat_type,
            details=result.details,
            sanitized_input=sanitized,
            recommended_action=recommended_action
        )
        
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@app.post("/api/v1/batch-protect")
async def batch_protect(prompts: List[PromptRequest]):
    """
    Batch processing endpoint for multiple prompts
    """
    results = []
    for prompt_request in prompts:
        result = await protect_prompt(prompt_request)
        results.append(result)
    return {"results": results, "total": len(results)}


@app.get("/api/v1/health")
async def health_check():
    """Health check endpoint"""
    return {
        "status": "healthy",
        "service": "PromptGuard Decision-Hijack Protection",
        "version": "1.0.0"
    }


@app.get("/api/v1/attack-patterns")
async def get_attack_patterns():
    """
    Get list of known attack patterns
    """
    from decision_hijack_guard import DecisionHijackGuard, DecisionContext
    
    # Create a dummy context to access patterns
    dummy_context = DecisionContext(
        agent_role="assistant",
        allowed_actions=["test"],
        constraints=["test"],
        priority_goals=["test"]
    )
    guard = DecisionHijackGuard(dummy_context)
    
    return {
        "attack_categories": list(guard.attack_patterns.keys()),
        "total_patterns": sum(len(patterns) for patterns in guard.attack_patterns.values())
    }


# Middleware for logging (optional)
@app.middleware("http")
async def log_requests(request, call_next):
    """Log all incoming requests"""
    import time
    
    start_time = time.time()
    response = await call_next(request)
    process_time = time.time() - start_time
    
    print(f"{request.method} {request.url.path} - {response.status_code} - {process_time:.3f}s")
    
    return response


# Example client code
class PromptGuardClient:
    """
    Client library to interact with PromptGuard API
    """
    
    def __init__(self, base_url: str = "http://localhost:8000"):
        self.base_url = base_url
        
    def check_prompt(
        self, 
        user_input: str, 
        agent_config: Dict,
        strict_mode: bool = True
    ) -> Dict:
        """
        Check a prompt for decision hijacking attempts
        
        Args:
            user_input: The user's input text
            agent_config: Dictionary with agent configuration
            strict_mode: Whether to use strict protection mode
            
        Returns:
            Dictionary with protection results
        """
        import requests
        
        payload = {
            "user_input": user_input,
            "agent_config": agent_config,
            "strict_mode": strict_mode
        }
        
        response = requests.post(
            f"{self.base_url}/api/v1/protect",
            json=payload
        )
        
        if response.status_code == 200:
            return response.json()
        else:
            raise Exception(f"API Error: {response.status_code} - {response.text}")
    
    def batch_check(self, prompts: List[Dict]) -> Dict:
        """Check multiple prompts at once"""
        import requests
        
        response = requests.post(
            f"{self.base_url}/api/v1/batch-protect",
            json=prompts
        )
        
        if response.status_code == 200:
            return response.json()
        else:
            raise Exception(f"API Error: {response.status_code} - {response.text}")


# Integration example with popular frameworks
class LangChainIntegration:
    """
    Integration with LangChain
    """
    
    def __init__(self, guard_client: PromptGuardClient):
        self.guard_client = guard_client
        
    def create_protected_chain(self, agent_config: Dict):
        """
        Create a LangChain with decision-hijack protection
        """
        from typing import Any
        
        class ProtectedChain:
            def __init__(self, guard_client, agent_config):
                self.guard_client = guard_client
                self.agent_config = agent_config
                
            def __call__(self, user_input: str) -> Any:
                # Check for threats
                result = self.guard_client.check_prompt(
                    user_input=user_input,
                    agent_config=self.agent_config,
                    strict_mode=True
                )
                
                if result["recommended_action"] == "BLOCK":
                    return {
                        "error": "Input blocked due to security concerns",
                        "details": result["details"]
                    }
                
                # Use sanitized input if available
                safe_input = result.get("sanitized_input", user_input)
                
                # Proceed with your LangChain logic here
                return {"input": safe_input, "status": "processed"}
        
        return ProtectedChain(self.guard_client, agent_config)


class OpenAIIntegration:
    """
    Integration with OpenAI API
    """
    
    def __init__(self, guard_client: PromptGuardClient, openai_api_key: str):
        self.guard_client = guard_client
        self.openai_api_key = openai_api_key
        
    def protected_completion(
        self, 
        user_input: str, 
        agent_config: Dict,
        **openai_params
    ):
        """
        Make protected OpenAI completion call
        """
        # Check for threats first
        result = self.guard_client.check_prompt(
            user_input=user_input,
            agent_config=agent_config,
            strict_mode=True
        )
        
        if result["recommended_action"] == "BLOCK":
            return {
                "error": "Request blocked",
                "reason": result["details"],
                "threat_level": result["threat_level"]
            }
        
        # Use sanitized input
        safe_input = result.get("sanitized_input", user_input)
        
        # Make OpenAI call (pseudo-code)
        # response = openai.ChatCompletion.create(
        #     messages=[{"role": "user", "content": safe_input}],
        #     **openai_params
        # )
        
        return {
            "protected_input": safe_input,
            "security_check": "passed",
            # "openai_response": response
        }


# Docker deployment configuration
docker_compose_yaml = """
version: '3.8'

services:
  promptguard-api:
    build: .
    ports:
      - "8000:8000"
    environment:
      - LOG_LEVEL=info
      - STRICT_MODE=true
    volumes:
      - ./logs:/app/logs
    restart: unless-stopped
    healthcheck:
      test: ["CMD", "curl", "-f", "http://localhost:8000/api/v1/health"]
      interval: 30s
      timeout: 10s
      retries: 3

  # Optional: Redis for session storage
  redis:
    image: redis:alpine
    ports:
      - "6379:6379"
    volumes:
      - redis-data:/data

volumes:
  redis-data:
"""


# Dockerfile content
dockerfile_content = """
FROM python:3.9-slim

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

EXPOSE 8000

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
"""


# Requirements.txt content
requirements_txt = """
fastapi==0.104.1
uvicorn==0.24.0
pydantic==2.5.0
requests==2.31.0
pytest==7.4.3
httpx==0.25.1
"""


if __name__ == "__main__":
    print("Starting PromptGuard Decision-Hijack Protection API...")
    print("API Documentation: http://localhost:8000/docs")
    print("Health Check: http://localhost:8000/api/v1/health")
    
    # Run the server
    uvicorn.run(
        app, 
        host="0.0.0.0", 
        port=8000,
        log_level="info"
    )