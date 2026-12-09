from fastapi import APIRouter, HTTPException

from app.engine.engine import Engine
from app.schemas.engine_result import AnalyzeRequest, EngineResult

router = APIRouter() 
engine = Engine()

@router.post("/analyze", response_model=EngineResult)
def analyze(request:AnalyzeRequest):
    try:
        result=engine.analyze(request.alert,request.flow)
        return result
    except KeyError as e:
        raise HTTPException(status_code=422,detail=f"missing feature:{e}")
        
