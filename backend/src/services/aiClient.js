async function analyzeAlert(alert, flow) {
  const url = `${process.env.AI_SERVICE_URL}/analyze`;

  let response;
  try {
    response = await fetch(url, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ alert, flow }),
    });
  } catch (err) {
    throw new Error(`Service IA injoignable : ${url}`);
  }

  if (!response.ok) {
    throw new Error(
      `Service IA : erreur ${response.status} - ${await response.text()}`,
    );
  }
  return response.json();
}

module.exports = { analyzeAlert };
