import logging

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field

from inference import CodeBERTDetector


logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("ml-engine")

detector = None
model_error = None

app = FastAPI(
    title="WAF ML Detection Engine",
    description="Isolated CodeBERT inference service",
    version="0.2.0",
)


@app.on_event("startup")
async def load_model():
    global detector, model_error

    try:
        logger.info("Loading CodeBERT ONNX model...")
        detector = CodeBERTDetector()
        model_error = None
        logger.info("CodeBERT model loaded successfully.")

    except Exception as exc:
        detector = None
        model_error = str(exc)
        logger.exception("Failed to load CodeBERT model.")


@app.get("/health")
async def health():
    return {
        "status": "alive",
        "service": "ml-engine",
    }


@app.get("/ready")
async def ready():
    if detector is None:
        raise HTTPException(
            status_code=503,
            detail="Model unavailable",
        )

    return {
        "status": "ready",
        "model": "codebert-onnx-quantized",
    }


class PredictionRequest(BaseModel):
    payload: str = Field(min_length=1, max_length=32768)


@app.post("/predict")
def predict(request: PredictionRequest):
    if detector is None:
        raise HTTPException(
            status_code=503,
            detail="Model is unavailable",
        )

    try:
        return detector.predict(request.payload)

    except Exception:
        logger.exception("Inference failed")
        raise HTTPException(
            status_code=500,
            detail="Inference failed",
        )
