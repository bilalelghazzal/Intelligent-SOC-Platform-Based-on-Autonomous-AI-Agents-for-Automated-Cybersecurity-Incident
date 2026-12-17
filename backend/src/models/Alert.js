const mongoose = require("mongoose");
//const engineResultSchema = require("./EngineResult");

const alertSchema = new mongoose.Schema(
  {
    id: { type: String, required: true }, // Flow ID
    timestamp: { type: Date, required: true },
    srcIP: { type: String, required: true },
    srcPort: Number,
    dstIP: { type: String, required: true },
    dstPort: Number,
    protocol: Number,
  },
  { timestamps: true },
);

module.exports = mongoose.model("Alert", alertSchema);
