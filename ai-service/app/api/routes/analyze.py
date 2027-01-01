from fastapi import APIRouter, HTTPException

from app.core.logging import get_logger
from app.engine.engine import Engine
from app.schemas.engine_result import AnalyzeRequest, EngineResult

router = APIRouter()
logger = get_logger(__name__)
engine = Engine()


@router.post("/analyze", response_model=EngineResult)
def analyze(request: AnalyzeRequest):
    try:
        result = engine.analyze(request.alert, request.flow)
        logger.info(
            "Alerte %s analysée (score=%.1f, attackType=%s, falsePositive=%s)",
            request.alert.id,
            result["score"],
            result["attackType"],
            result["falsePositive"],
        )
        return result
    except KeyError as e:
        logger.warning("Feature manquante pour %s : %s", request.alert.id, e)
        raise HTTPException(status_code=422, detail=f"missing feature:{e}")
