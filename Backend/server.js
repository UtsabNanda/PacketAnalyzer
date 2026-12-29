require("dotenv").config();

const http = require("http");
const WebSocket = require("ws");
const { Pool } = require("pg");

const HOST = "127.0.0.1";
const PORT = 8080;

// --------------------------------------------------
// POSTGRESQL
// --------------------------------------------------

const db = new Pool({
    host: process.env.DB_HOST,
    port: Number(process.env.DB_PORT),
    database: process.env.DB_NAME,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD
});

db.on("error", error => {
    console.error(
        "[PostgreSQL] Unexpected database error:",
        error.message
    );
});

// --------------------------------------------------
// DATA
// --------------------------------------------------

const recentPackets = [];
const recentAlerts = [];
const incidents = [];

const MAX_PACKETS = 100;
const MAX_ALERTS = 50;
const MAX_INCIDENTS = 100;

let incidentSequence = 0;

const INCIDENT_STATUSES = [
    "OPEN",
    "ACKNOWLEDGED",
    "INVESTIGATING",
    "RESOLVED"
];

// --------------------------------------------------
// HELPER FUNCTIONS
// --------------------------------------------------

function addPacket(packet) {
    recentPackets.push(packet);

    if (recentPackets.length > MAX_PACKETS) {
        recentPackets.shift();
    }
}

function addAlert(alert) {
    recentAlerts.push(alert);

    if (recentAlerts.length > MAX_ALERTS) {
        recentAlerts.shift();
    }
}

// --------------------------------------------------
// INITIALIZE INCIDENT SEQUENCE FROM DATABASE
// --------------------------------------------------

async function initializeIncidentSequence() {
    try {
        const result = await db.query(`
            SELECT
                COALESCE(
                    MAX(
                        CAST(
                            SUBSTRING(
                                incident_code
                                FROM 5
                            ) AS INTEGER
                        )
                    ),
                    0
                ) AS max_incident
            FROM incidents
            WHERE incident_code ~ '^INC-[0-9]+$'
        `);

        incidentSequence = Number(
            result.rows[0].max_incident
        );

        console.log(
            `[PostgreSQL] Incident sequence initialized at INC-${String(
                incidentSequence
            ).padStart(4, "0")}`
        );

    } catch (error) {
        console.error(
            "[PostgreSQL] Could not initialize incident sequence:",
            error.message
        );

        throw error;
    }
}

// --------------------------------------------------
// ADVANCED ALERT / INCIDENT CORRELATION
// --------------------------------------------------

const CORRELATION_WINDOW_MS = 5 * 60 * 1000;

const ATTACK_FAMILIES = {
    PORT_SCAN: "RECONNAISSANCE",
    SYN_FLOOD: "DOS",
    TRAFFIC_ANOMALY: "TRAFFIC",
    SIGNATURE_MATCH: "SIGNATURE",
    UNKNOWN: "OTHER"
};

function getAttackFamily(type) {
    const typeName = getAlertTypeName(type);

    return (
        ATTACK_FAMILIES[typeName] ||
        "OTHER"
    );
}

function areAlertsRelated(firstAlert, secondAlert) {
    const firstIp =
        firstAlert.sourceIp || "unknown";

    const secondIp =
        secondAlert.sourceIp || "unknown";

    if (
        firstIp === "unknown" ||
        secondIp === "unknown"
    ) {
        return false;
    }

    if (firstIp !== secondIp) {
        return false;
    }

    const firstTime = new Date(
        firstAlert.receivedAt ||
        firstAlert.detectedAt ||
        0
    ).getTime();

    const secondTime = new Date(
        secondAlert.receivedAt ||
        secondAlert.detectedAt ||
        0
    ).getTime();

    if (
        !Number.isFinite(firstTime) ||
        !Number.isFinite(secondTime)
    ) {
        return false;
    }

    if (
        Math.abs(firstTime - secondTime) >
        CORRELATION_WINDOW_MS
    ) {
        return false;
    }

    return (
        getAttackFamily(firstAlert.type) ===
        getAttackFamily(secondAlert.type)
    );
}

// --------------------------------------------------
// FIND EXISTING CORRELATED INCIDENT
// --------------------------------------------------

function findCorrelatedIncident(alert) {
    const newestFirst = [...incidents].reverse();

    for (const incident of newestFirst) {
        if (incident.status === "RESOLVED") {
            continue;
        }

        if (
            areAlertsRelated(
                incident,
                alert
            )
        ) {
            return incident;
        }
    }

    return null;
}

// --------------------------------------------------
// CREATE OR CORRELATE INCIDENT
// --------------------------------------------------

function createIncident(alert) {
    const correlatedIncident =
        findCorrelatedIncident(alert);

    if (correlatedIncident) {
        correlatedIncident.updatedAt =
            alert.receivedAt ||
            new Date().toISOString();

        if (
            Number(alert.severity) >
            Number(correlatedIncident.severity)
        ) {
            correlatedIncident.severity =
                alert.severity;
        }

        const alertType =
            getAlertTypeName(alert.type);

        const previousDescription =
            correlatedIncident.description ||
            "Security alert detected";

        correlatedIncident.description =
            `${previousDescription} | Correlated alert: ${alertType}`;

        correlatedIncident.correlatedAlertCount =
            (
                correlatedIncident.correlatedAlertCount ||
                1
            ) + 1;

        correlatedIncident.lastAlertType =
            alertType;

        console.log(
            `[CORRELATION] Alert correlated with ${correlatedIncident.incidentId} | ` +
            `Source: ${alert.sourceIp || "unknown"} | ` +
            `Family: ${getAttackFamily(alert.type)} | ` +
            `Alerts: ${correlatedIncident.correlatedAlertCount}`
        );

        return {
            incident: correlatedIncident,
            isCorrelated: true
        };
    }

    incidentSequence++;

    const now = new Date().toISOString();

    const incident = {
        incidentId:
            `INC-${String(
                incidentSequence
            ).padStart(4, "0")}`,

        detectedAt:
            alert.receivedAt || now,

        createdAt:
            alert.receivedAt || now,

        updatedAt:
            alert.receivedAt || now,

        severity: alert.severity,

        type: alert.type,

        sourceIp:
            alert.sourceIp || "unknown",

        description:
            alert.description ||
            "Security alert detected",

        status: "OPEN",

        correlatedAlertCount: 1,

        lastAlertType:
            getAlertTypeName(alert.type)
    };

    incidents.push(incident);

    if (incidents.length > MAX_INCIDENTS) {
        incidents.shift();
    }

    console.log(
        `[INCIDENT] New incident ${incident.incidentId} | ` +
        `Source: ${incident.sourceIp} | ` +
        `Type: ${getAlertTypeName(incident.type)}`
    );

    return {
        incident: incident,
        isCorrelated: false
    };
}

// --------------------------------------------------
// UPDATE INCIDENT STATUS
// --------------------------------------------------

function updateIncidentStatus(incidentId, status) {
    if (
        !INCIDENT_STATUSES.includes(status)
    ) {
        return null;
    }

    const incident = incidents.find(
        item => item.incidentId === incidentId
    );

    if (!incident) {
        return null;
    }

    incident.status = status;

    incident.updatedAt =
        new Date().toISOString();

    return incident;
}

// --------------------------------------------------
// SEND JSON
// --------------------------------------------------

function sendJson(res, statusCode, data) {
    const body = JSON.stringify(data);

    res.writeHead(
        statusCode,
        {
            "Content-Type": "application/json",
            "Content-Length": Buffer.byteLength(body)
        }
    );

    res.end(body);
}

// --------------------------------------------------
// READ REQUEST BODY
// --------------------------------------------------

function readRequestBody(req) {
    return new Promise(
        (resolve, reject) => {
            let body = "";

            req.on("data", chunk => {
                body += chunk;

                if (body.length > 1024 * 1024) {
                    reject(
                        new Error("Request body too large")
                    );

                    req.destroy();
                }
            });

            req.on("end", () => {
                resolve(body);
            });

            req.on("error", reject);
        }
    );
}

// --------------------------------------------------
// DATABASE HELPERS
// --------------------------------------------------

function getProtocolName(protocol) {
    switch (Number(protocol)) {
        case 6:
            return "TCP";

        case 17:
            return "UDP";

        case 1:
            return "ICMP";

        default:
            return "UNKNOWN";
    }
}

function getSeverityName(severity) {
    switch (Number(severity)) {
        case 1:
            return "LOW";

        case 2:
            return "MEDIUM";

        case 3:
            return "HIGH";

        case 4:
            return "CRITICAL";

        default:
            return "LOW";
    }
}

function getAlertTypeName(type) {
    switch (Number(type)) {
        case 0:
            return "PORT_SCAN";

        case 1:
            return "TRAFFIC_ANOMALY";

        case 2:
            return "SYN_FLOOD";

        case 3:
            return "SIGNATURE_MATCH";

        default:
            return "UNKNOWN";
    }
}

// --------------------------------------------------
// DATABASE CONNECTION TEST
// --------------------------------------------------

async function testDatabaseConnection() {
    try {
        const result = await db.query(
            "SELECT NOW() AS current_time"
        );

        console.log(
            "[PostgreSQL] Connected successfully"
        );

        console.log(
            "[PostgreSQL] Server time:",
            result.rows[0].current_time
        );

        return true;

    } catch (error) {
        console.error(
            "[PostgreSQL] Connection failed:",
            error.message
        );

        return false;
    }
}

// --------------------------------------------------
// AUTHORITATIVE ALERT COUNT
// --------------------------------------------------

async function getTotalAlertCount() {
    try {
        const result = await db.query(
            "SELECT COUNT(*) AS count FROM alerts"
        );

        return Number(result.rows[0].count);

    } catch (error) {
        console.error(
            "[PostgreSQL] Alert count failed:",
            error.message
        );

        throw error;
    }
}
// --------------------------------------------------
// SAVE PACKET TO DATABASE
// --------------------------------------------------

async function savePacketToDatabase(packet) {
    try {
        await db.query(`
            INSERT INTO packets
            (
                source_ip,
                destination_ip,
                source_port,
                destination_port,
                protocol,
                packet_size,
                tcp_syn,
                tcp_ack,
                tcp_fin,
                tcp_rst
            )
            VALUES
            ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)
        `, [
            packet.srcIp,
            packet.dstIp,
            packet.srcPort || null,
            packet.dstPort || null,
            getProtocolName(packet.protocol),
            packet.sizeBytes || 0,
            packet.syn || false,
            packet.ack || false,
            packet.fin || false,
            packet.rst || false
        ]);

    } catch (error) {
        console.error(
            "[PostgreSQL] Packet insert failed:",
            error.message
        );
    }
}

// --------------------------------------------------
// SAVE ALERT TO DATABASE
// --------------------------------------------------

async function saveAlertToDatabase(alert) {
    try {
        const result = await db.query(`
            INSERT INTO alerts
            (
                alert_type,
                severity,
                source_ip,
                description
            )
            VALUES
            ($1,$2,$3,$4)
            RETURNING alert_id
        `, [
            getAlertTypeName(alert.type),
            getSeverityName(alert.severity),
            alert.sourceIp || null,
            alert.description || "Security alert detected"
        ]);

        return result.rows[0].alert_id;

    } catch (error) {
        console.error(
            "[PostgreSQL] Alert insert failed:",
            error.message
        );

        return null;
    }
}

// --------------------------------------------------
// SAVE INCIDENT TO DATABASE
// --------------------------------------------------

async function saveIncidentToDatabase(incident, alertId) {
    try {
        await db.query(`
            INSERT INTO incidents
            (
                incident_code,
                alert_id,
                detected_at,
                severity,
                incident_type,
                source_ip,
                description,
                status
            )
            VALUES
            ($1,$2,$3,$4,$5,$6,$7,$8)
        `, [
            incident.incidentId,
            alertId,
            incident.detectedAt,
            getSeverityName(incident.severity),
            getAlertTypeName(incident.type),
            incident.sourceIp || null,
            incident.description || "Security alert detected",
            incident.status
        ]);

        return true;

    } catch (error) {
        console.error(
            "[PostgreSQL] Incident insert failed:",
            error.message
        );

        return false;
    }
}

// --------------------------------------------------
// SAVE FLOW TO DATABASE
// --------------------------------------------------

async function saveFlowToDatabase(
    flow
) {

    if (
        !flow ||
        !flow.srcIp ||
        !flow.dstIp ||
        !flow.protocol ||
        !flow.startTime ||
        !flow.endTime
    ) {
        throw new Error(
            "Invalid flow data: required fields are missing"
        );
    }

    const sourcePort = Number(flow.srcPort);
    const destinationPort = Number(flow.dstPort);
    const packetCount = Number(flow.packetCount);
    const byteCount = Number(flow.byteCount);

    if (
        !Number.isInteger(sourcePort) ||
        !Number.isInteger(destinationPort) ||
        !Number.isSafeInteger(packetCount) ||
        !Number.isSafeInteger(byteCount) ||
        sourcePort < 0 || sourcePort > 65535 ||
        destinationPort < 0 || destinationPort > 65535 ||
        packetCount < 0 ||
        byteCount < 0
    ) {
        throw new Error(
            "Invalid flow data: ports or counters are out of range"
        );
    }

    const result = await db.query(`
        INSERT INTO flows
        (
            source_ip,
            destination_ip,
            source_port,
            destination_port,
            protocol,
            start_time,
            end_time,
            packet_count,
            byte_count
        )
        VALUES
        ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        RETURNING flow_id
    `, [
        flow.srcIp,
        flow.dstIp,
        sourcePort,
        destinationPort,
        flow.protocol,
        flow.startTime,
        flow.endTime,
        packetCount,
        byteCount
    ]);

    return result.rows[0].flow_id;
}

// --------------------------------------------------
// UPDATE INCIDENT IN DATABASE
// --------------------------------------------------

async function updateIncidentInDatabase(
    incident
) {

    try {

        await db.query(`
            UPDATE incidents
            SET
                status = $1,
                severity = $2,
                description = $3,
                updated_at = CURRENT_TIMESTAMP
            WHERE incident_code = $4
        `, [

            incident.status,

            getSeverityName(
                incident.severity
            ),

            incident.description,

            incident.incidentId
        ]);

    } catch (error) {

        console.error(
            "[PostgreSQL] Incident update failed:",
            error.message
        );
    }
}

// --------------------------------------------------
// HTTP SERVER
// --------------------------------------------------

const server =
    http.createServer(
        async (
            req,
            res
        ) => {

            // --------------------------------------
            // CORS
            // --------------------------------------

            res.setHeader(
                "Access-Control-Allow-Origin",
                "*"
            );

            res.setHeader(
                "Access-Control-Allow-Methods",
                "GET, POST, PATCH, OPTIONS"
            );

            res.setHeader(
                "Access-Control-Allow-Headers",
                "Content-Type"
            );

            if (
                req.method ===
                "OPTIONS"
            ) {

                res.writeHead(204);

                res.end();

                return;
            }

            // --------------------------------------
            // HEALTH
            // --------------------------------------

            if (
                req.method === "GET" &&
                req.url ===
                    "/api/health"
            ) {

                sendJson(
                    res,
                    200,
                    {

                        status:
                            "ok",

                        service:
                            "NetPulse Backend",

                        websocket:
                            "enabled",

                        timestamp:
                            new Date()
                                .toISOString()
                    }
                );

                return;
            }

            // --------------------------------------
            // STATUS
            // --------------------------------------

            if (
                req.method === "GET" &&
                req.url ===
                    "/api/status"
            ) {

                let flowsStored = 0;

                let alertCount = 0;

                try {

                    const flowResult =
                        await db.query(
                            "SELECT COUNT(*) AS count FROM flows"
                        );

                    flowsStored =
                        Number(
                            flowResult
                                .rows[0]
                                .count
                        );

                    alertCount =
                        await getTotalAlertCount();

                } catch (error) {

                    console.error(
                        "[PostgreSQL] Status count failed:",
                        error.message
                    );
                }

                sendJson(
                    res,
                    200,
                    {

                        status:
                            "running",

                        packetsStored:
                            recentPackets.length,

                        alertsStored:
                            recentAlerts.length,

                        incidentsStored:
                            incidents.length,

                        flowsStored:
                            flowsStored,

                        totalAlerts:
                            alertCount,

                        websocketClients:
                            wss.clients.size,

                        timestamp:
                            new Date()
                                .toISOString()
                    }
                );

                return;
            }

            // --------------------------------------
            // START NEW MONITORING SESSION
            // --------------------------------------

            if (
                req.method === "POST" &&
                req.url ===
                    "/api/session/start"
            ) {

                recentPackets.length =
                    0;

                recentAlerts.length =
                    0;

                incidents.length =
                    0;

                await initializeIncidentSequence();

                console.log(
                    "[SESSION] New monitoring session started"
                );

                const alertCount =
                    await getTotalAlertCount();

                broadcast({

                    event:
                        "session_reset",

                    data: {

                        alertCount:
                            alertCount,

                        incidents:
                            []
                    }
                });

                sendJson(
                    res,
                    200,
                    {

                        success:
                            true,

                        alertCount:
                            alertCount
                    }
                );

                return;
            }

            // --------------------------------------
            // GET INCIDENTS
            // --------------------------------------

            if (
                req.method === "GET" &&
                req.url ===
                    "/api/incidents"
            ) {

                sendJson(
                    res,
                    200,
                    {

                        count:
                            incidents.length,

                        incidents:
                            incidents
                    }
                );

                return;
            }

            // --------------------------------------
            // UPDATE INCIDENT
            // --------------------------------------

            if (
                req.method === "PATCH" &&
                req.url.startsWith(
                    "/api/incidents/"
                )
            ) {

                try {

                    const incidentId =
                        decodeURIComponent(
                            req.url.substring(
                                "/api/incidents/"
                                    .length
                            )
                        );

                    const body =
                        await readRequestBody(
                            req
                        );

                    const request =
                        body.trim()
						                            ? JSON.parse(body)
                            : {};

                    const incident =
                        updateIncidentStatus(
                            incidentId,
                            request.status
                        );

                    if (!incident) {

                        sendJson(
                            res,
                            404,
                            {

                                success:
                                    false,

                                error:
                                    "Incident not found or invalid status"
                            }
                        );

                        return;
                    }

                    console.log(
                        `[INCIDENT] ${incident.incidentId} -> ${incident.status}`
                    );

                    await updateIncidentInDatabase(
                        incident
                    );

                    broadcast({

                        event:
                            "incident_updated",

                        data:
                            incident
                    });

                    sendJson(
                        res,
                        200,
                        {

                            success:
                                true,

                            incident:
                                incident
                        }
                    );

                } catch (error) {

                    console.error(
                        "Incident status API error:",
                        error.message
                    );

                    sendJson(
                        res,
                        400,
                        {

                            success:
                                false,

                            error:
                                error.message
                        }
                    );
                }

                return;
            }

            // --------------------------------------
            // GET PACKETS
            // --------------------------------------

            if (
                req.method === "GET" &&
                req.url ===
                    "/api/packets"
            ) {

                sendJson(
                    res,
                    200,
                    {

                        count:
                            recentPackets.length,

                        packets:
                            recentPackets
                    }
                );

                return;
            }

            // --------------------------------------
            // GET ALERTS
            // --------------------------------------

            if (
                req.method === "GET" &&
                req.url ===
                    "/api/alerts"
            ) {

                let alertCount =
                    0;

                try {

                    alertCount =
                        await getTotalAlertCount();

                } catch (error) {

                    console.error(
                        "[PostgreSQL] Alert API count failed:",
                        error.message
                    );
                }

                sendJson(
                    res,
                    200,
                    {

                        count:
                            recentAlerts.length,

                        totalAlerts:
                            alertCount,

                        alerts:
                            recentAlerts
                    }
                );

                return;
            }

            // --------------------------------------
            // RECEIVE PACKET FROM C++
            // --------------------------------------

            if (
                req.method === "POST" &&
                req.url ===
                    "/api/packet"
            ) {

                try {

                    const body =
                        await readRequestBody(
                            req
                        );

                    const packet =
                        JSON.parse(body);

                    packet.receivedAt =
                        new Date()
                            .toISOString();

                    addPacket(packet);

                    await savePacketToDatabase(
                        packet
                    );

                    console.log(
                        `[PACKET] ${packet.srcIp || "unknown"} -> ${packet.dstIp || "unknown"}`
                    );

                    broadcast({

                        event:
                            "packet",

                        data:
                            packet
                    });

                    sendJson(
                        res,
                        200,
                        {

                            success:
                                true,

                            message:
                                "Packet received"
                        }
                    );

                } catch (error) {

                    console.error(
                        "Packet API error:",
                        error.message
                    );

                    sendJson(
                        res,
                        400,
                        {

                            success:
                                false,

                            error:
                                error.message
                        }
                    );
                }

                return;
            }

            // --------------------------------------
            // RECEIVE FLOW FROM C++
            // --------------------------------------

            if (
                req.method === "POST" &&
                req.url ===
                    "/api/flow"
            ) {

                try {

                    const body =
                        await readRequestBody(
                            req
                        );

                    const flow =
                        JSON.parse(body);

                    const flowId =
                        await saveFlowToDatabase(
                            flow
                        );

                    console.log(
                        `[FLOW] Saved flow ID: ${flowId} | ` +
                        `${flow.srcIp}:${flow.srcPort} -> ` +
                        `${flow.dstIp}:${flow.dstPort}`
                    );

                    broadcast({

                        event:
                            "flow",

                        data:
                            flow
                    });

                    sendJson(
                        res,
                        200,
                        {

                            success:
                                true,

                            message:
                                "Flow received and saved",

                            flowId:
                                flowId
                        }
                    );

                } catch (error) {

                    console.error(
                        "Flow API error:",
                        error.message
                    );

                    sendJson(
                        res,
                        400,
                        {

                            success:
                                false,

                            error:
                                error.message
                        }
                    );
                }

                return;
            }

            // --------------------------------------
            // RECEIVE ALERT FROM C++
            // --------------------------------------

            if (
                req.method === "POST" &&
                req.url ===
                    "/api/alert"
            ) {

                try {

                    const body =
                        await readRequestBody(
                            req
                        );

                    const alert =
                        JSON.parse(body);

                    alert.receivedAt =
                        new Date()
                            .toISOString();

                    // ----------------------------------
                    // FIRST:
                    // Save alert to PostgreSQL.
                    // ----------------------------------

                    const alertId =
                        await saveAlertToDatabase(
                            alert
                        );

                    if (!alertId) {

                        throw new Error(
                            "Alert could not be stored in PostgreSQL"
                        );
                    }

                    // ----------------------------------
                    // Add to recent alert list.
                    // ----------------------------------

                    addAlert(alert);

                    // ----------------------------------
                    // CREATE OR CORRELATE INCIDENT
                    // ----------------------------------

                    const correlationResult =
                        createIncident(
                            alert
                        );

                    const incident =
                        correlationResult.incident;

                    const isCorrelated =
                        correlationResult.isCorrelated;

                    // ----------------------------------
                    // SAVE ONLY NEW INCIDENTS.
                    // ----------------------------------

                    if (!isCorrelated) {

                        const incidentSaved =
                            await saveIncidentToDatabase(
                                incident,
                                alertId
                            );

                        if (!incidentSaved) {

                            throw new Error(
                                `Incident ${incident.incidentId} could not be stored in PostgreSQL`
                            );
                        }

                    } else {

                        // UPDATE EXISTING INCIDENT.

                        await updateIncidentInDatabase(
                            incident
                        );
                    }

                    // ----------------------------------
                    // PostgreSQL is authoritative.
                    // ----------------------------------

                    const alertCount =
                        await getTotalAlertCount();

                    alert.incidentId =
                        incident.incidentId;

                    alert.status =
                        incident.status;

                    alert.correlated =
                        isCorrelated;

                    alert.correlationCount =
                        incident.correlatedAlertCount;

                    console.log(
                        `[ALERT] ${getAlertTypeName(alert.type)} | ` +
                        `Incident: ${incident.incidentId} | ` +
                        `Correlated: ${isCorrelated} | ` +
                        `Total alerts: ${alertCount}`
                    );

                    // ----------------------------------
                    // SEND NEW ALERT
                    // ----------------------------------

                    broadcast({

                        event:
                            "alert",

                        data:
                            alert,

                        alertCount:
                            alertCount,

                        incident:
                            incident,

                        isCorrelated:
                            isCorrelated
                    });

                    // ----------------------------------
                    // SEND INCIDENT EVENT
                    // ----------------------------------

                    if (isCorrelated) {

                        broadcast({

                            event:
                                "incident_updated",

                            data:
                                incident,

                            correlation:
                                true
                        });

                    } else {

                        broadcast({

                            event:
                                "incident_created",

                            data:
                                incident
                        });
                    }

                    // ----------------------------------
                    // RESPONSE
                    // ----------------------------------

                    sendJson(
                        res,
                        200,
                        {

                            success:
                                true,

                            message:
                                "Alert received",

                            alertCount:
                                alertCount,

                            correlated:
                                isCorrelated,

                            incident:
                                incident
                        }
                    );

                } catch (error) {

                    console.error(
                        "Alert API error:",
                        error.message
                    );

                    sendJson(
                        res,
                        400,
                        {

                            success:
                                false,

                            error:
                                error.message
                        }
                    );
                }

                return;
            }

            // ----------------------------------------------
            // HISTORICAL ANALYTICS
            // ALERTS BY SEVERITY
            // ----------------------------------------------

            if (
                req.method === "GET" &&
                req.url ===
                    "/api/analytics/alerts/severity"
            ) {

                try {

                    const result =
                        await db.query(`
                            SELECT
                                severity,
                                COUNT(*) AS alert_count
                            FROM alerts
                            GROUP BY severity
                            ORDER BY alert_count DESC
                        `);

                    sendJson(
                        res,
                        200,
                        {

                            success:
                                true,

                            data:
                                result.rows
                        }
                    );

                } catch (error) {

                    console.error(
                        "[Analytics] Alerts by severity failed:",
                        error.message
                    );

                    sendJson(
                        res,
                        500,
                        {

                            success:
                                false,

                            error:
                                "Failed to fetch alert severity analytics"
                        }
                    );
                }

                return;
            }

            // ----------------------------------------------
            // HISTORICAL ANALYTICS
            // ALERTS BY TYPE
            // ----------------------------------------------

            if (
                req.method === "GET" &&
                req.url ===
                    "/api/analytics/alerts/types"
            ) {

                try {

                    const result =
                        await db.query(`
                            SELECT
                                alert_type,
                                COUNT(*) AS alert_count
                            FROM alerts
                            GROUP BY alert_type
                            ORDER BY alert_count DESC
                        `);

                    sendJson(
                        res,
                        200,
                        {

                            success:
                                true,

                            data:
                                result.rows
                        }
                    );

                } catch (error) {

                    console.error(
                        "[Analytics] Alerts by type failed:",
                        error.message
                    );

                    sendJson(
                        res,
                        500,
                        {

                            success:
                                false,

                            error:
                                "Failed to fetch alert type analytics"
                        }
                    );
                }

                return;
            }
			            // ----------------------------------------------
            // HISTORICAL ANALYTICS
            // ALERT TREND - LAST 24 HOURS
            // ----------------------------------------------

            if (
                req.method === "GET" &&
                req.url ===
                    "/api/analytics/alerts/trend"
            ) {

                try {

                    const result =
                        await db.query(`
                            SELECT
                                hours.time_bucket,
                                COUNT(i.incident_code) AS alert_count
                            FROM
                            (
                                SELECT
                                    date_trunc(
                                        'hour',
                                        NOW()
                                    )
                                    -
                                    (
                                        generate_series(
                                            23,
                                            0,
                                            -1
                                        )
                                        * INTERVAL '1 hour'
                                    )
                                    AS time_bucket
                            ) AS hours

                            LEFT JOIN incidents i
                                ON date_trunc(
                                    'hour',
                                    i.detected_at
                                )
                                =
                                hours.time_bucket

                            GROUP BY
                                hours.time_bucket

                            ORDER BY
                                hours.time_bucket ASC
                        `);

                    sendJson(
                        res,
                        200,
                        {

                            success:
                                true,

                            data:
                                result.rows
                        }
                    );

                } catch (error) {

                    console.error(
                        "[Analytics] Alert trend analytics failed:",
                        error.message
                    );

                    sendJson(
                        res,
                        500,
                        {

                            success:
                                false,

                            error:
                                "Failed to fetch alert trend analytics"
                        }
                    );
                }

                return;
            }

            // ----------------------------------------------
            // UNKNOWN ROUTE
            // ----------------------------------------------

            sendJson(
                res,
                404,
                {

                    success:
                        false,

                    error:
                        "Route not found"
                }
            );
        }
    );

// --------------------------------------------------
// WEBSOCKET
// --------------------------------------------------

const wss =
    new WebSocket.Server({

        server:
            server,

        path:
            "/ws"
    });

// --------------------------------------------------
// WEBSOCKET CONNECTION
// --------------------------------------------------

wss.on(
    "connection",
    async socket => {

        console.log(
            "[WebSocket] Dashboard connected"
        );

        let alertCount =
            0;

        try {

            alertCount =
                await getTotalAlertCount();

        } catch (error) {

            console.error(
                "[WebSocket] Could not load alert count:",
                error.message
            );
        }

        socket.send(
            JSON.stringify({

                event:
                    "initial_state",

                data: {

                    packets:
                        recentPackets,

                    alerts:
                        recentAlerts,

                    incidents:
                        incidents,

                    alertCount:
                        alertCount
                }
            })
        );

        socket.on(
            "message",
            message => {

                console.log(
                    "[WebSocket] Message:",
                    message.toString()
                );
            }
        );

        socket.on(
            "close",
            () => {

                console.log(
                    "[WebSocket] Dashboard disconnected"
                );
            }
        );

        socket.on(
            "error",
            error => {

                console.error(
                    "[WebSocket] Error:",
                    error.message
                );
            }
        );
    }
);

// --------------------------------------------------
// BROADCAST
// --------------------------------------------------

function broadcast(message) {

    const data =
        JSON.stringify(message);

    wss.clients.forEach(
        client => {

            if (
                client.readyState ===
                WebSocket.OPEN
            ) {

                client.send(data);
            }
        }
    );
}

// --------------------------------------------------
// START SERVER
// --------------------------------------------------

server.listen(
    PORT,
    HOST,
    async () => {

        console.log("");

        console.log(
            "========================================"
        );

        console.log(
            "        NETPULSE BACKEND SERVER"
        );

        console.log(
            "========================================"
        );

        console.log(
            `HTTP API : http://${HOST}:${PORT}`
        );

        console.log(
            `WebSocket: ws://${HOST}:${PORT}/ws`
        );

        console.log(
            "Status   : RUNNING"
        );

        console.log(
            "========================================"
        );

        console.log("");

        const databaseConnected =
            await testDatabaseConnection();

        if (databaseConnected) {

            try {

                await initializeIncidentSequence();

            } catch (error) {

                console.error(
                    "[Startup] Incident sequence initialization failed:",
                    error.message
                );
            }

        } else {

            console.error(
                "[Startup] PostgreSQL connection unavailable."
            );
        }
    }
);