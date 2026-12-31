import * as THREE from "three";
import { colors } from "../commonStyles";

/** A name that always faces the reader, `size` units of the scene high. */
export function sign(text: string, at: THREE.Vector3, size = 0.42, colour: string = colors.textPri): THREE.Sprite {
  const canvas = document.createElement("canvas"), font = "600 48px system-ui, sans-serif", pen = canvas.getContext("2d")!;
  pen.font = font; canvas.width = Math.ceil(pen.measureText(text).width) + 20; canvas.height = 64;
  pen.font = font; pen.textBaseline = "middle"; pen.lineWidth = 10; pen.strokeStyle = colors.panelDark; pen.fillStyle = colour;
  pen.strokeText(text, 10, 34); pen.fillText(text, 10, 34);
  const o = new THREE.Sprite(new THREE.SpriteMaterial({ map: new THREE.CanvasTexture(canvas), depthTest: false }));
  o.scale.set((size * canvas.width) / canvas.height, size, 1); o.position.copy(at); o.renderOrder = 1;
  return o;
}
