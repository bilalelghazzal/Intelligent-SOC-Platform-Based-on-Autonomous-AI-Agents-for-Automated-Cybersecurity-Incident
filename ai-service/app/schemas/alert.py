from pydantic import BaseModel , Field
from datetime import datetime

class Alert(BaseModel):   
    id:str
    srcIP:str
    srcPort:int
    dstIP:str
    dstPort:int
    protocol:int 
    timestamp:datetime