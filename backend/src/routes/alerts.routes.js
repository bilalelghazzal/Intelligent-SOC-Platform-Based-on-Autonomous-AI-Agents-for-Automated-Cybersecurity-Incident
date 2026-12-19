const express = require("express");
const Alert = require("../models/Alert");
const EngineResult = require("../models/EngineResult");
const { analyzeAlert } = require("../services/aiClient");

const router = express.Router();

// POST v1 Alert & flow newtwork(feature)

router.post("/", async (req, res) => {
  const { alert, flow } = req.body;

  if (!alert || !flow) {
    return res.status(400).json({
      error: "alert et flow sont requis",
    });
  }

  try {
    //  AppelML Analysis
    const engineResult = await analyzeAlert(alert, flow);

    // Save alert
    const savedAlert = await Alert.create(alert);

    //  Save ML result
    const savedEngineResult = await EngineResult.create({
      ...engineResult,
      alertId: savedAlert._id,
      flowId: savedAlert.id,
    });

    //response
    res.status(201).json({
      alert: savedAlert,
      engineResult: savedEngineResult,
    });
  } catch (err) {
    const status = err.name === "ValidationError" ? 400 : 502;

    res.status(status).json({
      error: err.message,
    });
  }
});

// GET All EngineResults
router.get("/", async (req, res) => {
  try {
    const engineResults = await EngineResult.find().sort({
      createdAt: -1,
    });

    res.status(200).json({
      count: engineResults.length,
      engineResults,
    });
  } catch (err) {
    res.status(500).json({
      error: err.message,
    });
  }
});

// GET EngineResult by Flow IDs
router.get("/:id", async (req, res) => {
  try {
    const engineResult = await EngineResult.findOne({
      flowId: req.params.id,
    });

    if (!engineResult) {
      return res.status(404).json({
        error: "Engine result not found",
      });
    }

    res.status(200).json(engineResult);
  } catch (err) {
    res.status(500).json({
      error: err.message,
    });
  }
});

module.exports = router;
