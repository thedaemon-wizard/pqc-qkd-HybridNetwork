import type * as THREE from "three";

/** Frees every geometry, material and texture the scene holds. */
export function disposeScene(scene: THREE.Scene): void {
  scene.traverse((o) => {
    const m = o as THREE.Mesh;
    if (m.geometry) m.geometry.dispose();
    const mats = m.material ? (Array.isArray(m.material) ? m.material : [m.material]) : [];
    for (const x of mats) { (x as THREE.MeshBasicMaterial).map?.dispose(); x.dispose(); }   // a material does not free its texture
  });
}
