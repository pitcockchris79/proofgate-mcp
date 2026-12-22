/**
 * Ready-to-deploy verification rubrics for Founding Partner onboarding (Days 11-13).
 * Every template uses only deterministic checks supported by src/verifier.mjs.
 */
export const RUBRIC_TEMPLATES = {
  esp32_power_rail: {
    name: 'ESP32 / STM32 Power Rail & Brownout Bring-Up',
    category: 'hardware_bench',
    min_pass_score: 0.9,
    checks: [
      { id: 'rail_voltage_v', label: '3.3V Rail Loaded Voltage (V)', type: 'numeric_range', field: 'rail_voltage_v', min: 3.15, max: 3.45, required: true, weight: 2 },
      { id: 'ripple_mvpp', label: 'Peak-to-Peak Ripple (mVpp)', type: 'numeric_range', field: 'ripple_mvpp', min: 0, max: 45, required: true, weight: 2 },
      { id: 'thermal_ok', label: 'Peak Regulator Temp < 65C Confirmed', type: 'boolean_true', field: 'thermal_ok', required: true, weight: 1 },
      { id: 'boot_log', label: 'UART Boot Log Shows Zero Brownouts & PASS', type: 'regex', field: 'boot_log', pattern: 'BROWNOUT_COUNT=0.*PASS', required: true, weight: 2 },
      { id: 'scope_csv', label: 'Oscilloscope Capture CSV (SHA-256)', type: 'artifact_present', artifact_name: 'scope_capture.csv', min_bytes: 64, required: true, weight: 2 },
    ],
  },

  ble_beta_qa: {
    name: 'Mobile BLE Reconnect & Crash-Free Beta QA',
    category: 'beta_testing',
    min_pass_score: 0.85,
    checks: [
      { id: 'reconnect_rate_pct', label: 'BLE Reconnect Success Rate (%)', type: 'numeric_range', field: 'reconnect_rate_pct', min: 96, max: 100, required: true, weight: 3 },
      { id: 'avg_reconnect_ms', label: 'Average Reconnect Latency (ms)', type: 'numeric_range', field: 'avg_reconnect_ms', min: 50, max: 2500, required: true, weight: 2 },
      { id: 'zero_crashes', label: 'Zero Fatal App Crashes Confirmed', type: 'boolean_true', field: 'zero_crashes', required: true, weight: 2 },
      { id: 'summary_line', label: 'Summary Line Contains VERDICT=PASS', type: 'regex', field: 'summary_line', pattern: 'VERDICT=PASS', required: true, weight: 1 },
      { id: 'logcat_txt', label: 'Device Logcat / Crash Report Bundle (SHA-256)', type: 'artifact_present', artifact_name: 'ble_logcat.txt', min_bytes: 64, required: true, weight: 2 },
    ],
  },

  lora_rf_range: {
    name: 'LoRa / Sub-GHz RF Range & Packet-Loss Field Test',
    category: 'beta_testing',
    min_pass_score: 0.85,
    checks: [
      { id: 'distance_m', label: 'Verified Line-of-Sight Distance (m)', type: 'numeric_range', field: 'distance_m', min: 500, max: 20000, required: true, weight: 2 },
      { id: 'pdr_pct', label: 'Packet Delivery Ratio (%)', type: 'numeric_range', field: 'pdr_pct', min: 92, max: 100, required: true, weight: 3 },
      { id: 'avg_rssi_dbm', label: 'Average RSSI (dBm)', type: 'numeric_range', field: 'avg_rssi_dbm', min: -125, max: -20, required: true, weight: 2 },
      { id: 'band_match', label: 'Regulatory Band Confirmed (US915)', type: 'equals', field: 'band', expected: 'US915', required: true, weight: 1 },
      { id: 'packet_log', label: 'RF Telemetry Log CSV (SHA-256)', type: 'artifact_present', artifact_name: 'lora_field_log.csv', min_bytes: 64, required: true, weight: 2 },
    ],
  },

  pcb_thermal_soak: {
    name: 'Motor Driver / PCB Thermal Load Soak (60 min)',
    category: 'hardware_bench',
    min_pass_score: 0.9,
    checks: [
      { id: 'soak_minutes', label: 'Continuous Load Duration (min)', type: 'numeric_range', field: 'soak_minutes', min: 60, max: 180, required: true, weight: 2 },
      { id: 'max_mosfet_c', label: 'Peak MOSFET / Driver Temp (C)', type: 'numeric_range', field: 'max_mosfet_c', min: 15, max: 85, required: true, weight: 3 },
      { id: 'no_thermal_shutdown', label: 'Zero Thermal Faults / Shutdowns', type: 'boolean_true', field: 'no_thermal_shutdown', required: true, weight: 2 },
      { id: 'thermal_csv', label: 'Thermal Camera Image or CSV Log (SHA-256)', type: 'artifact_present', artifact_name: 'thermal_soak.jpg', min_bytes: 128, required: true, weight: 2 },
    ],
  },

  enclosure_ip65: {
    name: 'CNC / 3D-Printed IP65 Enclosure Tolerance & Seal Check',
    category: 'hardware_bench',
    min_pass_score: 0.9,
    checks: [
      { id: 'tolerance_mm', label: 'Max Dimensional Deviation (mm)', type: 'numeric_range', field: 'tolerance_mm', min: 0, max: 0.15, required: true, weight: 3 },
      { id: 'seal_pressure_psi', label: 'Hold Pressure After 15 min (PSI)', type: 'numeric_range', field: 'seal_pressure_psi', min: 2.0, max: 6.0, required: true, weight: 3 },
      { id: 'ingress_dry', label: 'Internal Tissue Indicator Dry', type: 'boolean_true', field: 'ingress_dry', required: true, weight: 2 },
      { id: 'caliper_report', label: 'Inspection Photo & Caliper Sheet (SHA-256)', type: 'artifact_present', artifact_name: 'inspection_sheet.pdf', min_bytes: 128, required: true, weight: 2 },
    ],
  },

  field_coi_geofence: {
    name: 'Commercial Field Maintenance (COI + GPS Geofence + Photo)',
    category: 'field_maintenance',
    min_pass_score: 0.9,
    checks: [
      { id: 'site_gps', label: 'On-Site Geofence Verification', type: 'geofence', field: 'gps', lat: 43.5801, lng: -84.2472, max_meters: 500, required: true, weight: 2 },
      { id: 'inspected_at', label: 'Completion Timestamp Freshness (<48h)', type: 'timestamp_within_hours', field: 'inspected_at', max_age_hours: 48, required: true, weight: 1 },
      { id: 'coi_confirmed', label: 'Active GL/COI Confirmed On-Site', type: 'boolean_true', field: 'coi_confirmed', required: true, weight: 2 },
      { id: 'work_notes', label: 'Job Checklist Summary Contains COMPLETE', type: 'regex', field: 'work_notes', pattern: 'COMPLETE', required: true, weight: 1 },
      { id: 'after_photo', label: 'After-Work Completion Photo (SHA-256)', type: 'artifact_present', artifact_name: 'after_completion.jpg', min_bytes: 128, required: true, weight: 2 },
    ],
  },
};
