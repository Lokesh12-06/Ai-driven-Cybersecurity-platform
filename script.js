let allData = [];

fetch("security_report.json")
  .then(r => r.json())
  .then(data => {
    allData = data;

    updateCards(data);
    renderTable(data);
    buildCharts(data);
    buildThreatIntel(data);

    if (data.length > 0) {
      document.getElementById("scanTime").innerText = data[0]["Last Scan"];
    }
  });

/* ===== TAB SWITCH ===== */
function showTab(id) {
  document.querySelectorAll(".tab-section").forEach(s => {
    s.classList.add("hidden");
  });
  document.getElementById(id).classList.remove("hidden");
}

/* ===== OVERVIEW ===== */
function updateCards(data) {
  document.getElementById("totalDevices").innerText =
    "Total Devices: " + data.length;

  document.getElementById("highRisk").innerText =
    "High Risk: " + data.filter(d => d["Risk Level"] === "HIGH").length;

  document.getElementById("blocked").innerText =
    "Blocked: " + data.filter(d => d["Firewall Action"] === "BLOCK").length;
}

/* ===== TABLE ===== */
function icon(type) {
  if (type.includes("Router")) return "🌐 Router";
  if (type.includes("Laptop")) return "💻 Laptop";
  return "📱 Mobile / Server";
}

function renderTable(data) {
  const body = document.getElementById("tableBody");
  body.innerHTML = "";

  data.forEach(d => {
    const tr = document.createElement("tr");
    tr.className = d["Risk Level"].toLowerCase();

    tr.innerHTML = `
      <td>${d["IP Address"]}</td>
      <td>${icon(d["Device Type"])}</td>
      <td>${d["OS Guess"]}</td>
      <td>${d["Risk Level"]}</td>
      <td>${d["Open Ports Count"]}</td>
      <td>${d["Attack Surface Impact"]}</td>
      <td>
        <span class="fw ${d["Firewall Action"] === "BLOCK" ? "fw-block" : "fw-allow"}">
          ${d["Firewall Action"]}
        </span>
      </td>
    `;
    body.appendChild(tr);
  });
}

/* ===== GRAPHS ===== */
function buildCharts(data) {
  const risk = { HIGH:0, MEDIUM:0, LOW:0 };
  data.forEach(d => risk[d["Risk Level"]]++);

  new Chart(document.getElementById("riskChart"), {
    type: "doughnut",
    data: {
      labels: ["HIGH","MEDIUM","LOW"],
      datasets: [{
        data: [risk.HIGH, risk.MEDIUM, risk.LOW],
        backgroundColor: ["#ef4444","#facc15","#22c55e"]
      }]
    }
  });

  new Chart(document.getElementById("portChart"), {
    type: "bar",
    data: {
      labels: data.map(d => d["IP Address"]),
      datasets: [{
        label: "Open Ports",
        data: data.map(d => d["Open Ports Count"]),
        backgroundColor: "#38bdf8"
      }]
    },
    options: { scales: { x: { display:false } } }
  });
}
/* ===== THREAT INTEL ===== */
function buildThreatIntel(data) {
  const list = document.getElementById("threatIntel");
  list.innerHTML = "";

  data.forEach(d => {
    if (d["Risk Level"] === "HIGH") {
      const li = document.createElement("li");
      li.innerText =
        `${d["Device Type"]} (${d["IP Address"]}) exposes ${d["Open Ports Count"]} ports`;
      list.appendChild(li);
    }
  });

  if (list.children.length === 0) {
    list.innerHTML = "<li>No critical threats detected</li>";
  }
}