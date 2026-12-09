from fastapi import FastAPI
from app.api.routes import analyze,health

app=FastAPI(title="SOC AI Service",version="1.0.0")

#call the routers
app.include_router(health.router)
app.include_router(analyze.router)
