/**
 * Another group's TLS 1.3 handshakes over TCP and QUIC with ML-DSA certificates, beside this page's sizes and the two limits of
 * firstFlight.ts (checklist row 4.4g.59). tools/published-measurements/first_flight.py wrote publishedFlights.json.
 */
import { INITIAL_WINDOW, quicLimit } from "./firstFlight";
import FLIGHTS from "./publishedFlights.json";

export { FLIGHTS };
export type Flight = (typeof FLIGHTS.cells)[number];
export const flightsOver = (group: string): Flight[] => FLIGHTS.cells.filter((c) => c.group === group);

/** Round trips to the client's Finished: one for TCP's own handshake, one for TLS 1.3's, and one more where the server has to wait. */
export const tcpTrips = (recordBytes: number) => 2 + (recordBytes > INITIAL_WINDOW ? 1 : 0);
export const quicTrips = (messageBytes: number, clientHello: number) => 1 + (messageBytes > quicLimit(clientHello) ? 1 : 0);
