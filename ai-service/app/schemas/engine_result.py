from pydantic import BaseModel
from app.schemas.alert import Alert


class IOC(BaseModel):
    type:str
    value:str | int
    role:str

class EngineResult(BaseModel):
    iocs:list[IOC]
    features:dict[str,float]
    score:float 
    falsePositive:bool
    attackType:str
    probabilities:dict[str,float]

class AnalyzeRequest(BaseModel):
    alert:Alert
    flow:dict[str,float] # valeur bruite du flux cd 